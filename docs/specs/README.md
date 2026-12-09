# Especificações do Serviço de Evidências

A fonte de verdade é [argos-infra/docs/project](https://github.com/Argos-Exam-Monitor-System/argos-infra/tree/develop/docs/project). As specs daqui detalham somente o trabalho deste repositório. Divergências com os contratos comuns precisam de decisão no repositório responsável.

Antes da implementação, Murilo revisa e aprova explicitamente a spec e suas propostas. Resultados de testes são independentes do status documental: use PASS, FAIL, BLOCKED ou A EXECUTAR, sempre com evidência.

| Issue | Tarefa | Spec | Status | Pendências |
| --- | --- | --- | --- | --- |
| [#1](https://github.com/Argos-Exam-Monitor-System/argos-evidence/issues/1) | T22 · Serviço de Evidências (Rust/Axum) | [001](001-servico-evidencias.md) | EM REVISÃO | 17 testes locais e 29 verificações reais PASS; quatro fluxos BLOCKED no ensaio do serviço. O envio pelo cliente real (CT-073) passou no ensaio da T25, registrado na seção 12 da spec. CI, revisão, produção com volume e recuperação S3 incerta pendentes |

Trabalhar em uma issue por vez e apresentar o resultado a Murilo antes de passar à próxima. Não fazer commit, push, merge ou fechar issue automaticamente. Usar branches `tipo/descricao-curta` e mensagens `tipo: descrição curta`, sem assinatura ou coautoria do agente.

As demais issues não receberam specs nesta etapa. A #2 está fechada; a #3 (CI) está aberta e tem trabalho local preservado em `feature/t40-ci`, fora do `develop` remoto. Não tratar esse trabalho como integrado ou como CI validado.
