# ARGOS Evidence

Serviço de Evidências do ARGOS, em Rust/Axum. Recebe JPEGs enviados pelo cliente, valida o token da prova e o SHA-256, grava no MinIO e publica em `api.evidencias.recebidas` antes de confirmar o recebimento.

A implementação da [T22 / #1](https://github.com/Argos-Exam-Monitor-System/argos-evidence/issues/1) está em revisão. Escopo, aprovação, resultados e bloqueios ficam na [SPEC-001](docs/specs/001-servico-evidencias.md). O [índice](docs/specs/README.md) acompanha uma issue por vez. O workflow da T40/#3 continua fora desta entrega; verificações locais não comprovam CI remoto.

## Fonte de verdade

Vale [argos-infra/docs/project](https://github.com/Argos-Exam-Monitor-System/argos-infra/tree/develop/docs/project), especialmente o [registro de decisões](https://github.com/Argos-Exam-Monitor-System/argos-infra/blob/develop/docs/project/decisoes.md), o [contrato de evidências](https://github.com/Argos-Exam-Monitor-System/argos-infra/blob/develop/docs/project/contratos/evidencias.md) e o [contrato de mensageria da API](https://github.com/Argos-Exam-Monitor-System/argos-backend/blob/develop/docs/contracts/messaging.md).

## Executar e verificar

Rust 1.95 ou superior, Cargo e as dependências reais da infra são necessários. Em Linux, a compilação usa compilador C, OpenSSL de desenvolvimento e pkg-config; o Dockerfile já traz as ferramentas de build e instala o OpenSSL necessário à execução. SQLite é compilado junto ao executável.

```sh
cargo build --workspace --locked
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo run --locked -p argos-evidence
```

Os comandos rodam na raiz deste repositório. A aplicação lê variáveis do processo; não carrega `.env` automaticamente. Use [`.env.example`](.env.example) como referência e exporte a configuração antes de executar. As credenciais devem ser as identidades de serviço provisionadas pela infra, nunca as administrativas.

| Variável | Uso |
| --- | --- |
| `ARGOS_EVIDENCE_LISTEN` | Endereço HTTP; padrão local `127.0.0.1:8082`; no contêiner, `0.0.0.0:8082`. |
| `ARGOS_EVIDENCE_JWKS_URL` | Obrigatória. JWKS da API, por exemplo `http://api:8080/.well-known/jwks.json` na rede Docker. |
| `ARGOS_EVIDENCE_STATE_DIR` | Obrigatória. Diretório privado e persistente do registro de recebimentos. Local: `.state`; contêiner: `/var/lib/argos-evidence`. |
| `MINIO_ENDPOINT` | Obrigatória. Endpoint S3 do MinIO. |
| `MINIO_BUCKET` | Obrigatória; `argos-evidence`, conforme a política da infra. |
| `MINIO_ACCESS_KEY`, `MINIO_SECRET_KEY` | Obrigatórias. Identidade de evidências, somente escrita em `sessoes/*` e consulta da localização do bucket. |
| `RABBITMQ_HOST`, `RABBITMQ_PORT` | Padrões locais `127.0.0.1` e `5672`. |
| `RABBITMQ_USER`, `RABBITMQ_PASSWORD` | Obrigatórias. Identidade de evidências, escrita no exchange `argos.evidencias`. |

JWT, credenciais, imagens e dados pessoais não são registrados nos logs JSON. A chave privada da API não é configuração deste serviço. Ele aceita apenas ES256, `kid` conhecido, emissor `argos-api`, audience `argos-evidence` e claims válidas. Não acessa o banco da API nem lê objetos do MinIO.

## Receber uma evidência

`POST /evidence/{evidence_id}` recebe o próprio JPEG no corpo, com:

- `Authorization: Bearer <token da prova obtido no heartbeat>`;
- `Content-Type: image/jpeg`;
- `X-Argos-Sha256: <SHA-256 hexadecimal dos bytes enviados>`.

O limite é de 2.000.000 bytes, inclusive sem `Content-Length`; os primeiros bytes precisam identificar JPEG. São permitidos 30 pedidos por minuto por conexão autenticada, incluindo reenvios e pedidos inválidos após autenticação. Trocar o token ou o `jti` não renova a cota. Há no máximo oito uploads em processamento por instância, para limitar memória.

| Status | Significado |
| --- | --- |
| `201` | Primeiro pedido concluído: objeto gravado e aviso confirmado pelo broker. |
| `200` | Reenvio do mesmo id/hash/escopo; aviso confirmado, sem regravar o objeto. |
| `400` | Id ou header de hash malformado. |
| `401` | Token ausente, inválido ou vencido; access token do Keycloak não substitui o token da prova. |
| `403` | Id já vinculado a outra sessão, participação ou conexão no registro local. |
| `409` | Id com outro hash/tamanho, ou objeto preexistente cuja origem não pôde ser comprovada. |
| `413` / `415` / `422` | Corpo grande / tipo ou assinatura JPEG incorretos / hash divergente. |
| `429` | Cota da conexão atingida; `Retry-After` informa segundos até a próxima janela. |
| `503` | Dependência, persistência ou capacidade indisponível; `Retry-After: 10`. Com os oito envios simultâneos ocupados, o pedido já autenticado espera até 2 s por uma vaga antes dessa resposta. |

O objeto usa `sessoes/{session_id}/{participation_id}/{evidence_id}.jpg`, com sessão e participação extraídas do token assinado. O PUT é condicional, sem sobrescrita. Bucket privado, Governance e retenção de 180 dias são provisionados pela infra. A aplicação não declara topologia RabbitMQ: verifica os recursos existentes e publica mensagem persistente com `mandatory`, `message_id=evidence_id` e confirmação por até 5 s.

A gravação usa uma parte multipart, com checksum de transporte, e finalização `If-None-Match: *`. O PUT condicional simples retornou 404 para chave nova no MinIO fixado; a finalização multipart segue o mecanismo já testado pela infra na T48. O corpo da resposta de finalização também é validado, pois S3 pode responder 200 contendo um erro XML. Falhas podem deixar partes não finalizadas; a identidade de evidências não tem `AbortMultipartUpload`, portanto sua inspeção e limpeza exigem administração. Nenhuma permissão de exclusão foi acrescentada.

## Recibo AMQP

O exchange `argos.evidencias` recebe a routing key `api.evidencias.recebidas`.
O body é JSON persistente com `message_id=evidence_id`. Os seis campos são
`evidence_id`, `storage_key`, `sha256`, `size_bytes`, `received_at` e
`connection_id`. O último é o UUID da claim autenticada persistida no
journal (P-02 da T23). Ele é acrescentado ao publicar, inclusive na
recuperação de um aviso gravado por uma versão anterior. O publisher mantém
os outros campos e o horário originais. A API aceita avisos legados para
reconciliação com o evento de origem e verifica o vínculo quando recebe
`connection_id`.
[Contrato de mensageria](https://github.com/Argos-Exam-Monitor-System/argos-backend/blob/develop/docs/contracts/messaging.md).

## Persistência, reenvio e recuperação

O diretório de estado contém `receipts.sqlite3` em WAL com sincronização FULL e uma trava de escritor. O registro liga o id ao hash, ao escopo assinado e ao payload original do aviso. Ele não contém JPEGs ou tokens. Só uma instância escritora pode usar esse diretório; réplicas com volumes distintos não compartilham idempotência nem cota.

Depois de um PUT confirmado, a falha do broker preserva o objeto e deixa o aviso pendente. O reenvio ou o reconciliador periódico, a cada 10 s, publica o aviso sem regravar o JPEG, inclusive após reinício. Se a confirmação AMQP se perder, pode haver republicação com o mesmo `message_id`: a entrega é ao menos uma vez, com consumo idempotente pela API.

Se a conexão cair durante o PUT, ou o processo parar entre o PUT e o registro local do resultado, não há como provar a identidade do objeto usando uma credencial que só escreve. O serviço preserva o registro como incerto e responde `503` com `code=storage_reconciliation_required`. Ele não assume sucesso, não publica o aviso e não sobrescreve o objeto. Esse caso exige reconciliação administrativa: conferir objeto/hash e estado antes de liberar o aviso. Não apagar o registro ou o volume para tentar resolver. A reconciliação automática dessa janela requer contrato/capacidade adicional e permanece uma limitação explícita da T22.

Não descartar o diretório de estado em recriações, atualizações ou rollback. Antes de ativar o profile `evidencias` em produção, a infra precisa montar um volume dedicado em `/var/lib/argos-evidence` e revisar a operação/retenção desse registro. Essa alteração de produção não faz parte desta branch. O Dockerfile executa como usuário sem root e aceita esse volume; o overlay de integração já o monta.

O token atual autoriza a conexão, sem listar ids de evidências pendentes ou carregar o instante efetivo de encerramento. A API/T23 continua responsável pelo vínculo com o evento e pela conferência do prazo real após encerramento antecipado, conforme `014-Q-08`. A validação criptográfica deste serviço não comprova sozinha essas regras.

## Saúde, métricas e testes reais

`GET /health` retorna `UP`/200 quando o registro local, a localização do bucket, o broker e as chaves necessárias estão disponíveis; caso contrário, `DOWN`/503. O JWKS é obtido somente do endereço configurado e fica em cache por até 60 s, com buscas limitadas a uma a cada 5 s. `/metrics` expõe contadores e duração acumulada em formato Prometheus, sem ids como labels, e `argos_evidence_receipts{state}`, a quantidade de recebimentos em cada estado do registro local (`uncertain` e `collision` pedem ação administrativa). Não publicar essas rotas no proxy externo.

O teste abaixo requer Docker, Python 3 e `cryptography` no executor; as demais dependências de teste ficam na imagem do runner. Por padrão, espera a infra no diretório pai; use `--infra-root` para outra localização.

```sh
python tests/run_integration.py
```

O executor usa o `compose.yaml`, o realm, os jobs e a topologia do checkout da infra, com [overlay de teste](tests/compose.integration.yaml). Gera credenciais sintéticas em memória, projeto/rede/volumes exclusivos e cópias LF dos scripts para compatibilidade com checkout Windows; não lê o `.env` do usuário nem altera os scripts originais. Constrói e executa API, serviço, dashboard e proxy com PostgreSQL, Keycloak, MinIO e RabbitMQ reais. O login usa authorization code com PKCE, sem habilitar password grant.

Verifica upload, rejeições, limite com streaming, concorrência, permissões S3, ausência de rota, queda do broker, recuperação sem regravação, recriação do contêiner e indisponibilidade do MinIO. A fixture JPEG contém apenas uma imagem sintética de 8 × 8 pixels. Resultados JSONL ficam em `target/<projeto>/results.jsonl`, sem segredos. No fim, somente os contêineres desse projeto são parados; os volumes são preservados, sem `down -v` ou prune. O runner guarda tokens sintéticos temporariamente no volume de teste para as fases de recuperação; esse volume não deve ser compartilhado ou versionado.

O ensaio automático deste repositório verifica o produtor T22. A integração local com o consumidor da T23 tem registro próprio. O envio pelo cliente real (T25) foi exercitado pelo ensaio do argos-client (`tests/t25/run_real_evidence.py`), registrado na seção 12 da SPEC-001. O runner deste repositório não roda o cliente e continua registrando esse fluxo como BLOCKED, assim como a etapa de relatórios; HTTP gerado pelo teste e aviso encontrado na fila não contam como E2E desses componentes.

## Branches

Branches `tipo/descricao-curta`; commits `tipo: descrição curta`. Alterações voltam ao `develop` por PR com revisão humana. A cada issue, apresentar resultados a Murilo e aguardar aprovação antes de iniciar outra. Sem commits, pushes ou fechamento de issues automáticos e sem assinatura/coautoria do agente.
