# ARGOS Evidence

Serviço de Evidências do ARGOS, em Rust com Axum. Recebe os prints de tela enviados pelo cliente ARGOS, confere o hash, grava no MinIO e avisa a API pela fila `api.evidencias.recebidas`.

A implementação é a T22 ([#1](https://github.com/Argos-Exam-Monitor-System/argos-evidence/issues/1)). Por enquanto o repositório só tem este README e o `.gitignore`.

## Fonte de verdade

A fonte de verdade do projeto (escopo, requisitos, registro de decisões, contratos comuns, arquitetura, modelo de dados e testes) está em [argos-infra/docs/project](https://github.com/Argos-Exam-Monitor-System/argos-infra/tree/develop/docs/project) e vale sobre qualquer documento deste repositório, issue ou cópia no Drive (`0312-Q15`). Este repositório não copia esses documentos; aponta para eles. Antes de implementar, leia:

- o [contrato de evidências](https://github.com/Argos-Exam-Monitor-System/argos-infra/blob/develop/docs/project/contratos/evidencias.md): envio, autorização, hash, chave no MinIO e estados;
- o [registro de decisões](https://github.com/Argos-Exam-Monitor-System/argos-infra/blob/develop/docs/project/decisoes.md);
- o [contrato de mensageria](https://github.com/Argos-Exam-Monitor-System/argos-backend/blob/develop/docs/contracts/messaging.md) do backend, para a fila `api.evidencias.recebidas`.

## Branches

`main` e `develop` são protegidas: mudança só por PR para o `develop`, com 1 aprovação de outra pessoa e as conversas resolvidas, sem push direto nem force push. Branch de trabalho no formato `tipo/descricao-curta`; commits no formato `tipo: descrição curta`.
