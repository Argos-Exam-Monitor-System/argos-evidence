# SPEC-001 — Serviço de Evidências (Rust/Axum)

## Metadados

| Campo | Valor |
| --- | --- |
| Repositório | argos-evidence |
| Issue | [#1 · T22 · Serviço de Evidências (Rust/Axum)](https://github.com/Argos-Exam-Monitor-System/argos-evidence/issues/1) |
| Tarefa / tipo | T22 / feat |
| Status | EM REVISÃO — implementação local validada; critérios integrais ainda bloqueados |
| Versão / data | 0.2 / 06/12/2026 |
| Responsável | Murilo (@murlokfs) |
| Planejamento da issue | Sprint 5; 5 SP; dificuldade média |
| Branch documental | docs/spec-001-servico-evidencias |
| Branch de implementação / destino | feat/servico-evidencias / develop |
| Fontes consultadas | argos-infra `1c7c20a`; argos-backend `553db07`; argos-client `906dcb4`; argos-evidence `d61e49a`; issue #1 consultada em 06/12/2026 |
| Aprovação | Murilo respondeu “isso mesmo” ao pedido de revisão e aprovação desta spec e das propostas da seção 11, autorizando a execução nesta conversa. Os bloqueios do E2E não foram considerados resolvidos por essa aprovação. |

## 1. Contexto

O cliente envia os prints a um serviço dedicado, que verifica o recebimento, grava o JPEG no MinIO e publica o aviso para a API. O cliente não recebe credenciais de armazenamento ou mensageria. Alertas continuam sujeitos à análise humana.

O `develop` remoto contém README, `.gitignore`, Dockerfile e `.dockerignore`, sem workspace Cargo ou serviço executável. O esqueleto e o CI existentes em `feature/t40-ci` pertencem a um histórico local distinto; serão avaliados como referência, sem mesclar históricos ou antecipar a #3.

A infraestrutura já define filas, permissões por serviço, bucket privado e retenção. O Compose local sobe dependências; a produção tem o serviço `evidence` no profile `evidencias`, porta interna 8082, ainda dependente da T22.

## 2. Objetivo

Implementar o recebimento autenticado e idempotente de JPEGs, com integridade SHA-256, persistência no MinIO e confirmação de publicação no RabbitMQ antes de confirmar sucesso ao cliente. Falhas não podem provocar sobrescrita de evidência, sucesso falso ou perda silenciosa do aviso.

## 3. Escopo

- Workspace Rust, executável `argos-evidence`, Axum e configuração compatível com o Dockerfile e as variáveis já propostas na infra.
- `POST /evidence/{evidence_id}`, com corpo binário `image/jpeg`, token no header `Authorization: Bearer` e `X-Argos-Sha256`.
- Validação ES256 pelo JWKS da API, limites de corpo e envios, prefixo autorizado, Object Lock e publisher confirms.
- Idempotência, concorrência, recuperação de falhas e observabilidade descritas abaixo, após decisão sobre P-04.
- Cópia local de `argos-common` e do vetor canônico da T16, com origem fixada em commit. O crate atual do cliente contém apenas `Classification`; não presumir implementação de HMAC existente. A cópia não transfere ao serviço a responsabilidade de validar a cadeia dos eventos.
- Testes unitários relevantes, testes de integração com serviços reais e roteiro reproduzível para o ambiente completo. Registro de evidências com dados sintéticos.
- README com execução e configuração efetivamente implementadas; mudanças no Dockerfile somente se necessárias para executar o serviço.

## 4. Fora do escopo

Consumo, vínculo, estados, alertas e consulta da T23 na API, T25 (captura e envio pelo cliente), T40/#3 (workflow e proteção de branches), T41/#4 (mutação) e ADR institucional da T43/#5. A política de descarte após 180 dias pertence à infra; não criar limpeza paralela no serviço.

Não alterar `argos-infra/docs/project`, contratos do backend, políticas do MinIO ou Compose de produção nesta branch. Qualquer necessidade identificada entra em alteração própria, aprovada no repositório responsável. Nenhum deploy, publicação, push, merge ou fechamento de issue integra esta etapa.

## 5. Rastreabilidade

| Fonte | Relação |
| --- | --- |
| RF-36, RF-38; RNF-07, RNF-13 a RNF-15, RNF-17, RNF-22, RNF-25, RNF-28, RNF-32; RN-18 | Captura associada ao evento, reenvio, autorização, integridade e retenção. Captura e estado público continuam nos respectivos componentes. |
| `BCK-B6` / `API-Q-07`, `014-Q-08`, `014-Q-11`, `PT-PD-02` | ES256, claims, chave vigente no JWKS e validade do token. |
| `0312-Q1`, `0312-Q2`, `API-Q-09`, `PT-PD-04`, `PT-PD-07` | Header de hash, limite por conexão, chave do objeto, divisão da verificação e uma evidência por evento. |
| `INF-I5`, `INF-I6`, `MQ-RT-22`, `INF-I2`, `INF-I3`, `INF-I8` | Topologia externa, retenção, escrita no prefixo, proxy e organização dos ambientes. |
| EVD-010, EVD-011, EVD-012, EVD-013, EVD-021, NFR-22, CT-073 | Casos pedidos na issue; alcance e bloqueios registrados na seção 9. |
| MQ-008, EVD-014, NFR-22B | Integração com o consumidor real da T23; não declarar PASS do sistema verificando apenas o produtor. |

## 6. Regras de negócio e contratos existentes

1. A chave é `sessoes/{session_id}/{participation_id}/{evidence_id}.jpg`. Sessão e participação vêm exclusivamente das claims assinadas; o id da rota é UUID. O corpo não pode escolher outro bucket ou caminho.
2. O hash é SHA-256 dos bytes recebidos. Divergência com o header responde `422`, sem gravar objeto nem publicar aviso. A comparação com o hash do evento pertence à API.
3. Primeiro envio: `201` somente depois da gravação e da confirmação do broker. Mesmo id e hash: `200`, sem nova versão de objeto ou publicação normal duplicada. Mesmo id com outro hash: `409`.
4. Se o aviso não foi confirmado, o reenvio precisa recuperar sua publicação. MinIO ou RabbitMQ indisponível: `503` com `Retry-After`. O JPEG já gravado não pode ser removido para compensar falha do broker.
5. A entrega é ao menos uma vez. Se o broker aceitou a mensagem e a confirmação se perdeu, a recuperação pode republicar o mesmo `message_id`; a API precisa consumir idempotentemente por `evidence_id`. O critério da issue “um aviso” é verificável no reenvio normal, mas não prova entrega exatamente uma vez sob falha de confirmação.
6. A credencial do serviço mantém somente as permissões existentes: `s3:GetBucketLocation` no bucket e `s3:PutObject` em `sessoes/*`. Não usar root, leitura de objetos, listagem, exclusão ou bypass de Governance para contornar idempotência.
7. Retenção de 180 dias em Governance e bucket privado são provisionados pela infra. Não usar `PUT` simples para sobrescrever um id já existente; versionamento e Object Lock não substituem idempotência.

## 7. Requisitos técnicos

### HTTP e autorização

- JWT com `alg=ES256`, `kid` conhecido, chave EC P-256, assinatura válida, `iss=argos-api`, `aud=argos-evidence`, `jti`, `iat`, `exp` e UUIDs de sessão, participação e conexão. Access token do Keycloak não substitui token da prova.
- Usar apenas o endereço JWKS configurado em `ARGOS_EVIDENCE_JWKS_URL`; não seguir URL fornecida pelo token. Cache com atualização controlada quando o `kid` não for conhecido; falha de obtenção da chave não autoriza o pedido.
- Não há `evidence_id`, lista de pendências ou instante efetivo de encerramento no token atual. Não inventar essas claims ou um header de conexão como prova adicional de identidade. Ver pendência D-01.
- O limite de tamanho deve valer também sem `Content-Length` e com transferência segmentada. Tipo JPEG deve conferir no header e nos primeiros bytes. Limite de memória e de requisições em voo deve ser compatível com os 256 MB propostos no Compose de produção.
- Propostas de respostas adicionais: `400` para id/hash malformado; `401` para token ausente/inválido/vencido; `413` para corpo acima do limite; `415` para tipo não JPEG. Não devolver token, credenciais ou conteúdo do print em erros.

### Armazenamento, fila e recuperação

- `MINIO_ENDPOINT`, `MINIO_BUCKET`, `MINIO_ACCESS_KEY`, `MINIO_SECRET_KEY`; S3 com autenticação do serviço e criação condicional do objeto. O PUT simples com If-None-Match retornou 404 no MinIO fixado. A implementação usa uma parte multipart e finalização condicional, seguindo os testes da T08/T48 sem alterar permissões. O XML de sucesso também precisa ser validado. Partes incompletas não podem ser abortadas com a credencial atual e exigem limpeza administrativa; validar e registrar essa limitação.
- `RABBITMQ_HOST`, `RABBITMQ_PORT`, `RABBITMQ_USER`, `RABBITMQ_PASSWORD`; validar a topologia passivamente, sem declarar ou alterar filas/exchanges.
- Publicar mensagem persistente e roteável para `api.evidencias.recebidas`, com `mandatory`, publisher confirms, `content_type=application/json` e `message_id=evidence_id`. Timeout, nack ou retorno por ausência de rota contam como falha.
- O aviso de `argos-backend/docs/contracts/messaging.md` contém `evidence_id`,
  `storage_key`, `sha256`, `size_bytes`, `received_at` UTC e `connection_id`
  (P-02 da **T23**, aprovada em 08/12). O publisher combina os cinco metadados
  originais com o UUID da coluna `connection_id` do journal, obtido da claim
  autenticada. A recuperação lê os avisos em estado `STORED`. O payload
  armazenado, o timestamp e os estados SQLite são preservados.
- Persistir a informação necessária para distinguir recebido, gravação incerta, aviso pendente e aviso confirmado; não depender somente de mapa em memória. Resolver P-04 antes de escolher biblioteca ou formato dessa persistência.
- Testar duas requisições simultâneas, dois hashes concorrentes, reinício e perda da confirmação. Estado desconhecido não pode produzir `200/201` nem sobrescrever objeto.

### Operação

- `ARGOS_EVIDENCE_LISTEN`, padrão compatível com `0.0.0.0:8082` no contêiner; portas de teste publicadas somente em loopback.
- `/health` sem segredos, informando indisponibilidade das dependências necessárias; `/metrics` com contadores e durações sem ids de sessão/conexão/evidência como labels. Métricas não precisam ser expostas pelo proxy público.
- Logs JSON sem JWT, chaves, senhas, corpo JPEG ou dados pessoais. Encerramento controlado, timeouts finitos e falhas de configuração claras.
- Dependências centralizadas em `[workspace.dependencies]`, `Cargo.lock` versionado, sem `unwrap`/`expect` no caminho de produção. Usar o cliente Rust existente como referência, sem copiar dependências de Windows para o serviço Linux.

## 8. Critérios de aceitação

- CA-01: Token real da API, JPEG válido e hash correspondente produzem `201`, uma versão do objeto no prefixo correto e aviso confirmado com o payload contratado.
- CA-02: Arquivo grande, tipo incorreto, hash divergente e token inválido são rejeitados sem efeitos no armazenamento ou fila.
- CA-03: Reenvio normal do mesmo id/hash retorna `200`; id/hash divergente retorna `409`; não surgem objetos, versões ou avisos normais extras, inclusive sob concorrência.
- CA-04: Falha do broker após a gravação retorna `503`, mantém o objeto e permite completar o aviso após recuperação, sem regravar o JPEG. Reinício não elimina a informação de recuperação.
- CA-05: MinIO fora não publica aviso; mensagem sem rota ou sem confirmação não produz sucesso. Os erros temporários e o rate limit incluem `Retry-After` positivo.
- CA-06: Retenção e permissões são verificadas com credenciais específicas e uma identidade administrativa usada somente pelo verificador isolado; a aplicação não recebe essas credenciais administrativas.
- CA-07: Testes relevantes, formatação, Clippy e build Linux passam; evidências distinguem testes locais, integração com serviços reais e E2E bloqueado por outro componente.
- CA-08: Murilo recebe o relatório da issue e aprova o resultado antes de começar outra issue. Revisão humana e CI remoto continuam requisitos separados da validação local.

## 9. Estratégia de testes — ambiente completo obrigatório

Executar em projeto Compose isolado, com nomes, rede, portas e volumes exclusivos. Reutilizar imagens, jobs e topologia da infra; não modificar volumes, bancos, realms, buckets ou filas do ambiente já em uso. Dados e identidades exclusivamente sintéticos. Não executar `down -v`, prune ou limpeza genérica.

Subir PostgreSQL, RabbitMQ, jobs de provisionamento, MinIO e Keycloak reais; compilar e executar a API real com as migrations vigentes e o serviço de evidências em Linux. Obter o token por ingresso, aprovação e heartbeat reais, usando autenticação de desenvolvimento documentada. Validar também o caminho pelo Nginx e conferir os demais componentes do sistema no ensaio completo. Serviços ou fluxos ainda não implementados devem aparecer como BLOCKED; fixtures HTTP não substituem o cliente real da T25 nem o consumidor real da T23.

| Cenário | Caso oficial / alcance | Resultado esperado | Estado inicial |
| --- | --- | --- | --- |
| JPEG acima do limite, no limite e sem Content-Length | EVD-010 | Rejeição acima do limite; nenhum efeito indevido | PASS |
| Content-Type incorreto e corpo não JPEG | EVD-011 | Rejeição sem objeto/aviso | PASS |
| Hash divergente; header malformado | EVD-012, NFR-22 | Rejeição; arquivo não persistido | PASS |
| Header de hash ausente | Negativo complementar da T22 | Rejeição sem objeto/aviso; cenário separado ainda não executado | A EXECUTAR |
| Token ausente, expirado, adulterado, outro issuer/audience/kid | EVD-013, parte criptográfica | Rejeição | PASS |
| Token de outra conexão para evidência específica; envio após encerramento | EVD-013 completo | Aplicar decisão D-01; não declarar cobertura sem vínculo verificável | BLOCKED para o caso completo. O envio depois do encerramento pelo cliente real foi exercitado no ensaio da T25 (seção 12): aceito dentro dos 10 min, com a API em `received_late`, e não enviado depois, com a API em `not_received`. O token de outra conexão continua sem cobertura |
| Token obtido no heartbeat real | Integração T15 → T22 | Claims e assinatura aceitas sem chave privada no serviço | PASS |
| Upload válido e reenvio; chamadas concorrentes; recriação do contêiner | EVD-021 | Mesmo objeto e versão; resposta idempotente; conflito preserva original | PASS |
| MinIO fora, RabbitMQ fora e falta de rota | Resiliência da T22; MQ-008 lado produtor | 503; objeto preservado; aviso pendente recuperado do volume sem novo upload | PASS |
| Confirmação perdida depois de o broker aceitar | Falha ambígua de publicação | Não prometer exatamente uma vez; cenário determinístico separado ainda não executado | A EXECUTAR |
| Consumo real e atualização do estado na API | MQ-008 completo, EVD-014, NFR-22B | Vínculo, estado e integridade no evento real | Ver a validação do addendum da T23 na seção 12. O ensaio da T25 também levou prints do cliente real a `received`, `received_late` e `not_received` |
| Envio pelo cliente real sem credencial S3/AMQP | CT-073 completo | Cliente usa somente HTTP autorizado | PASS no ensaio da T25 (seção 12) |
| Excesso de envios e tentativas de trocar o jti para contornar a cota | 0312-Q2 | Limite por connection_id; 429 e Retry-After | PASS |
| Política e retenção do objeto | MQ-RT-22, INF-I6 | Escrita só em sessoes/; leitura/exclusão negadas; Governance/180 dias, sem comprovar expiração temporal | PASS |
| /health, /metrics, logs e Dockerfile | Operação | Saúde coerente, amostra de logs sem segredos; build executável Linux não root | PASS |
| fmt, clippy e testes do workspace | Qualidade local | Sem erro/aviso; vetor canônico conferido | PASS |

O ensaio só poderá ser declarado completo quando os componentes e fluxos exigidos estiverem disponíveis e testados. Testes isolados ou do produtor não liberam os casos completos acima.

## 10. Plano de implementação após aprovação

- [ ] Resolver propostas e a divergência de autorização com os responsáveis, registrando decisões compartilhadas em PR próprio quando necessário.
- [x] Criar workspace e configuração; revisar o material preservado de CI sem implementar a #3.
- [x] Implementar verificação do token, corpo/hash e limite por conexão.
- [x] Implementar gravação restrita, estado durável aprovado e publicação confirmada, com recuperação e concorrência; a janela S3 incerta permanece uma limitação, sem recuperação automática.
- [x] Adicionar observabilidade e documentação operacional.
- [ ] Criar o ambiente de teste isolado e executar a matriz com serviços reais e o ensaio completo possível; registrar bloqueios remanescentes.
- [x] Atualizar esta spec com comandos, resultados e evidências; preparar diff e sugestão de commit para revisão de Murilo. Aprovação da entrega ainda pendente.

## 11. Propostas e pendências para aprovação

As propostas P-01 a P-05 foram autorizadas na resposta “isso mesmo” de Murilo nesta conversa. O desenho avaliado e os bloqueios que continuam existentes estão registrados abaixo. Essa autorização não altera contratos universais nem reduz critérios da issue ou do projeto.

| Item | Proposta ou decisão necessária | Situação |
| --- | --- | --- |
| P-01 · tamanho | Interpretar 2 MB como 2.000.000 bytes, inclusive; corpo maior retorna 413, inclusive em streaming. O contrato atual não define bytes versus MiB. | APROVADA nesta conversa; implementada |
| P-02 · limite por conexão | 30 pedidos de upload por janela de 60 s por connection_id autenticado, incluindo reenvios e pedidos inválidos após autenticação. Renovar o token/jti não renova a cota. 429 traz o tempo restante em segundos; estado limitado em memória com descarte de conexões inativas. Esse limite não é a regra de 2 min por ocorrência do cliente. | APROVADA nesta conversa; implementada; até 10.000 janelas em memória |
| P-03 · erros temporários | Retry-After de 10 s para indisponibilidade; timeout de confirmação do broker de 5 s, seguindo a referência já adotada na T20. Oito uploads simultâneos limitam os corpos em memória a aproximadamente 16 MB, dentro dos 256 MB previstos para o serviço. | APROVADA nesta conversa; implementada |
| P-04 · persistência da idempotência | Avaliada a proposta de registro local durável: SQLite compilado no executável, WAL/FULL, volume dedicado e trava de uma instância escritora, sem JWT/JPEG. PUT condicional impede sobrescrita. Após PUT confirmado, o aviso pendente sobrevive a reinício. Se o processo cai durante o PUT ou antes de registrar seu sucesso, a credencial de escrita não permite provar o resultado: manter estado incerto e 503, exigindo reconciliação administrativa. Nunca presumir sucesso a partir de um 412. Volume/operação/retenção em produção exigem alteração própria na infra; reserva na API seria outro contrato. | Proposta autorizada; implementação inicial em testes; recuperação automática da janela incerta NÃO resolvida |
| P-05 · avisos sob falha ambígua | Manter ao menos uma vez e consumo idempotente: um aviso no reenvio normal; possível republicação quando a confirmação se perdeu. Registrar a ressalva no critério “um aviso” da issue, sem prometer exatamente uma vez. | APROVADA nesta conversa; contrato exige confirmação e consumidor idempotente |
| D-01 · autorização individual e prazo | O JWT atual autoriza sessão/participação/conexão, não uma evidência individual. O exp segue o horário-limite + 10 min; encerramento antecipado não revoga o token já emitido (014-Q-08). A spec 014 do backend atribui à T23 a conferência do prazo efetivo. Falta definir como demonstrar “outra conexão” e “somente pendentes”, inclusive com aviso antes do evento. Confirmar a divisão de responsabilidades ou aprovar contrato de autorização adicional nos repositórios responsáveis; não inventar claims, confiar em ids não assinados ou marcar EVD-013 completo como PASS. | Bloqueador contratual a decidir com Murilo/API |
| D-02 · validação completa | T08/infra#11 está CLOSED; artefatos existem. A implementação local da T23 é testada em conjunto com este addendum. O cliente ainda depende do envio da T25. Aprovação da implementação da T22 não prova os casos de integração ainda dependentes dessas tarefas. | Dependências de E2E registradas; não considerar issue concluída sem ensaio exigido ou decisão humana explícita sobre os bloqueios |
| D-03 · CI | #3 está OPEN, workflow somente em branch local preservada. O critério de CI verde permanece pendente até a integração/autorização da #3. Não misturar as issues sem autorização. | Dependência para Definition of Done |

## 12. Registro de preparação e validação

O registro abaixo é da preparação, anterior à aprovação e à implementação. Não comprova funcionamento da T22. A execução funcional subsequente será registrada separadamente, preservando também as falhas encontradas.

| Comando / verificação em 06/12/2026 | Observado | Status / limite |
| --- | --- | --- |
| git fetch origin --prune, em cada um dos seis repositórios ARGOS | Referências remotas atualizadas; develop local alinhado ao remoto | PASS; sem push ou commits |
| git switch develop; git merge --ff-only origin/develop | Infra, backend, cliente, dashboard e relatórios atualizados sem merge commit | PASS; alteração local da infra e ZIP do cliente preservados |
| Fast-forward do antigo develop de argos-evidence | Git recusou por históricos sem ancestral comum | FAIL da tentativa; nenhum merge forçado |
| Preservação e checkout do develop remoto de argos-evidence | Antigo develop renomeado para chore/preservar-develop-local; novo develop acompanha origin/develop em d61e49a. feature/t40-ci e demo/t40-ci-clippy-warning mantidas | PASS; commits antigos preservados |
| docker compose --env-file .env.example config --quiet, sem variável complementar | ARGOS_DEV_PASSWORD ausente no exemplo | FAIL de pré-condição; nenhum arquivo de segredo alterado |
| Mesmo comando com ARGOS_DEV_PASSWORD sintética somente no processo, restaurada ao fim | Exit code 0 | PASS de configuração de desenvolvimento, não de runtime |
| docker compose -f compose.yaml --env-file .env.example config --quiet | Exit code 0 | PASS de configuração base |
| docker compose -f compose.yaml -f compose.prod.yaml --env-file .env.prod.example config --quiet | Exit code 0 | PASS de configuração de produção; nenhum deploy executado |
| docker compose ps -a | Apenas PostgreSQL e Keycloak em execução, ambos healthy | BLOCKED para ambiente completo; não foi executado up nesta preparação |
| cargo --version; rustc --version | Ambos 1.100.1 | PASS de disponibilidade da toolchain; sem workspace compilável no develop atual |
| git diff --check; conferência dos links locais e espaços finais nos três documentos alterados/criados | Nenhum erro; links locais existentes | PASS de revisão documental; arquivos novos conferidos explicitamente |
| Testes funcionais, build do serviço e E2E completo | Não executados; serviço ainda sem implementação e spec não aprovada | BLOCKED |

### Validação após a aprovação

A tabela abaixo resume as rodadas. Os relatórios, o JSONL e o manifesto das execuções não são versionados, por decisão do Murilo em 08/12/2026. O registro de preparação acima é histórico e não substitui esses resultados.

| Arquivos / comando | Observado | Status / limite |
| --- | --- | --- |
| Workspace; cargo fmt --all -- --check | Formatação aprovada | PASS |
| Workspace; cargo clippy --workspace --all-targets --locked -- -D warnings | Sem warnings após correção do laço de métricas, sem desabilitar o check | PASS |
| Workspace; cargo test --workspace --locked | Cinco testes aprovados, incluindo vetor idêntico ao da infra | PASS |
| Dockerfile; build release --locked em Linux | Executável produzido e iniciado como usuário argos, com limite de 256 MiB no ensaio | PASS |
| tests/run_integration.py; projeto argos-t22-2ae08ece | Exit 0; 29 registros PASS e quatro BLOCKED, com dependências reais e sem mocks de emissor/S3/AMQP | PASS do escopo executado; ensaio integral BLOCKED |
| RabbitMQ fora, recriação do serviço, retorno do broker sem novo upload | Aviso recuperado autonomamente do volume; reenvio 200, sem outra versão ou aviso normal extra | PASS |
| Queda simulada entre finalização S3 e registro local | 503 storage_reconciliation_required, nenhum aviso ou sobrescrita | PASS da recusa segura; reconciliação automática não implementada |
| Projetos anteriores / falhas de execução | CRLF no job RabbitMQ e 404 no PUT condicional simples; ajustados no executor e no cliente S3, sem alterar infra ou políticas | FAIL históricos preservados no relatório; execução atual aprovada |
| Ajustes após revisão independente, 08/12/2026 | `argos-common` passa a trazer `integrity.rs` e os 9 testes do vetor como cópia idêntica do cliente, no lugar de uma segunda implementação do HMAC; a vaga de capacidade é pedida depois da autenticação, com espera de até 2 s; `argos_evidence_receipts{state}` em `/metrics`; `code` no log da requisição; `fs2` removido; testes do roteador com emissor JWKS local para tokens, cabeçalhos, cota e armazenamento fora do ar. fmt, clippy e 17 testes aprovados | PASS local. `tests/run_integration.py` reexecutado em 08/12/2026 com o código ajustado, projeto `argos-t22-19792153`: exit 0, 29 PASS e os mesmos quatro BLOCKED |
| Ensaio da T25 com o cliente real, 09/12/2026, projeto `argos-t25-8020a890` ([SPEC-013 do argos-client](https://github.com/Argos-Exam-Monitor-System/argos-client/blob/develop/docs/specs/013-prints-e-envio-de-evidencias.md), seção 12) | Cliente Windows nativo com o `Agent` real e prints sintéticos, contra este serviço (c9a51a2), a API (5d99acd), MinIO, RabbitMQ, Keycloak e proxy reais. 11 PASS e 2 BLOCKED. Cobriu: `201` com o hash e a chave `sessoes/{sessão}/{participação}/{id}.jpg`; serviço parado e religado; resposta perdida com reenvio `200`; `429` com `Retry-After`; reinício do cliente; imagem alterada recusada com `422`; envio depois do fim (`received_late`) e vencimento (`not_received`). Nenhuma credencial ou endereço do MinIO e do RabbitMQ na fila, na saída ou nos executáveis do cliente. O download pela API exigiu, no ensaio, dar à API o usuário de leitura do MinIO (`MINIO_ENDPOINT`, `MINIO_API_*`), que o `tests/compose.integration.yaml` deste repositório não traz; a T25 usa um overlay próprio. Nenhum defeito do serviço encontrado | PASS de CT-073; EVD-013 completo segue BLOCKED (D-01) |
| Ensaio completo, CI remoto e revisão humana | Dependências e limites das seções 9 e 11 permanecem pendentes | BLOCKED / revisão pendente; issue não concluída |

### Addendum P-02 da T23

O produtor está em `feature/connection-id-evidence-receipt` sobre o `develop`
`92eda3c7c659a09f41e4243faab99ca80575110b`. O PR do produtor, a revisão
documental em argos-infra e o PR consumidor da T23 são entregas separadas.
Publicar primeiro a API capaz de aceitar as duas formas do aviso. A T22
continua enviando pelo mesmo exchange, routing key e fila. A homologação
da T23 usou o Compose habitual e a T22 na porta 8082. Com o RabbitMQ real
restaurado, a versão nova recuperou um aviso gravado pela T22 anterior no
mesmo journal e entregou à API a origem e o `received_at` originais. O
reenvio do mesmo upload recebeu `200`. A revisão do addendum passou
`cargo fmt`, Clippy com `-D warnings` e os 19 testes do workspace.

## 13. Definition of Done

- [x] Spec e propostas P-01 a P-05 autorizadas por Murilo nesta conversa; limitações e dependências integrais continuam registradas.
- [ ] Implementação e critérios de aceitação atendidos sem relaxar contratos.
- [ ] Testes aplicáveis executados no ambiente completo, com resultados e limitações reais.
- [x] Evidências e README atualizados; fixtures sintéticas e nenhuma credencial real nos arquivos preparados para revisão.
- [ ] CI aprovado, revisão humana e integração no develop conforme fluxo da equipe.
- [ ] Resultado da issue apresentado a Murilo e próxima issue autorizada separadamente.

## 14. Referências

- [Fonte de verdade](https://github.com/Argos-Exam-Monitor-System/argos-infra/tree/develop/docs/project), especialmente [decisões](https://github.com/Argos-Exam-Monitor-System/argos-infra/blob/develop/docs/project/decisoes.md), [evidências](https://github.com/Argos-Exam-Monitor-System/argos-infra/blob/develop/docs/project/contratos/evidencias.md), [arquitetura](https://github.com/Argos-Exam-Monitor-System/argos-infra/blob/develop/docs/project/arquitetura/README.md), requisitos e Plano de Testes v5.6.
- [Mensageria do backend](https://github.com/Argos-Exam-Monitor-System/argos-backend/blob/develop/docs/contracts/messaging.md) e [SPEC-014 / T15](https://github.com/Argos-Exam-Monitor-System/argos-backend/blob/develop/docs/specs/014-heartbeat-blacklist-assinada-e-token-da-prova.md).
- [T08 / infra#11](https://github.com/Argos-Exam-Monitor-System/argos-infra/issues/11), [política de escrita](https://github.com/Argos-Exam-Monitor-System/argos-infra/blob/develop/minio/policies/evidencias-write.json), compose.yaml, compose.override.yaml e compose.prod.yaml no commit de infra registrado nos metadados.
- [Cliente Rust e argos-common](https://github.com/Argos-Exam-Monitor-System/argos-client/tree/develop/crates/argos-common), no commit registrado nos metadados; vetor canônico em argos-infra/docs/project/contratos/vetor-hmac.json.
- [PutObject / Object Lock e checksum de transporte](https://docs.aws.amazon.com/AmazonS3/latest/API/API_PutObject.html), [CompleteMultipartUpload / erro no corpo de resposta 200](https://docs.aws.amazon.com/AmazonS3/latest/API/API_CompleteMultipartUpload.html) e [validação multipart da própria infra](https://github.com/Argos-Exam-Monitor-System/argos-infra/blob/develop/tests/t08/RESULTADOS-T48-MINIO.md), consultados durante a implementação.
