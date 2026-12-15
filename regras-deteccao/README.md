# Regras de detecção

## Sigma — `dns_correios_lookalike.yml`

Regra Sigma sobre logs de DNS (adaptável a proxy trocando o campo
`QueryName` pelo host da URL): alerta quando um domínio contendo a marca
“correios” é resolvido **fora** do domínio oficial `correios.com.br`.

Para que serve: depois de bloquear os IOCs, a pergunta operacional é
“alguém clicou?”. Esta regra procura exatamente isso nos logs, inclusive
para domínios novos da mesma campanha que ainda não estão na tabela de
IOCs — ela detecta o padrão (marca fora do domínio oficial), não só os
indicadores já conhecidos.

Status: `test`. É uma regra de laboratório, derivada dos IOCs deste
repositório; antes de produção, validar no ambiente e ajustar os filtros.

Falsos positivos esperados (documentados também no `.yml`):

- ferramenta de segurança resolvendo o nome para análise;
- domínio citado em relatório/base de ameaças consultado pela equipe;
- domínio legítimo de terceiro contendo a palavra “correios”.

## YARA — não incluída, de propósito

Uma regra YARA sobre o `.eml` assinaria uma única amostra: frágil como
detecção e fácil de contornar mudando uma palavra do assunto. Ficou de
fora para não prometer detecção que não se sustenta; a Sigma acima ataca
o comportamento (clique em domínio lookalike), que é o que importa.
