# Investigação de E-mail de Phishing

[English version](README-en.md)

Você recebe um e-mail dizendo que sua encomenda foi retida e que precisa pagar uma taxa de R$ 67,69 em até 2 horas para liberar a entrega. O link parece ser dos Correios. É golpe, e este projeto mostra como eu provei isso sem clicar em nada.

**O que foi feito:** investiguei a mensagem como um analista SOC faria: preservei a evidência com hash, analisei conteúdo e cabeçalhos, verifiquei a autenticação do e-mail (SPF, DKIM e DMARC), examinei o link sem acessá-lo, extraí os indicadores de comprometimento (IOCs) de forma segura e fechei com veredito e resposta recomendada.

**O que encontrei:** phishing, com confiança alta. A autenticação falhou nas três verificações, remetente, resposta e retorno estavam em três domínios diferentes e o texto do link imitava o site oficial apontando para um domínio falso.

**Por que isso importa:** esse golpe existe de verdade no Brasil, com a mesma isca e o mesmo valor. Quem clica entrega dados pessoais e paga o Pix para o golpista. O projeto mostra que dá para separar e-mail legítimo de golpe com evidência, não com achismo, e registrar a investigação de um jeito que outra pessoa consiga reproduzir.

## Por que criei este projeto

Depois de concluir a certificação Google Cybersecurity, eu queria transformar estudo em prática e treinar o fluxo completo de uma investigação de phishing: preservar a evidência, analisar cabeçalhos e autenticação, examinar o link sem clicar, extrair indicadores com segurança e registrar um veredito que outra pessoa consiga reproduzir.

## O que aprendi

Um sinal isolado não fecha uma investigação. A parte comportamental explica por que a vítima clica: urgência, valor pequeno e expectativa de receber uma encomenda. A parte técnica mostra por que a mensagem não é legítima: domínios divergentes, autenticação sem alinhamento e texto do link diferente do destino real.

> **Transparência:** Análise executada com apoio de IA e validada integralmente pelo autor, hash da evidência, execução do script na própria máquina e conferência da saída contra a leitura dos cabeçalhos. A seção "O que eu validei por conta própria", no relatório, lista as checagens efetuadas.
>
> A amostra analisada é simulada, criada para este laboratório, imitando o golpe da "taxa de regularização de encomenda". Todos os domínios usam `.example` e os IPs são de faixas de documentação, nenhum link é real e nenhum dado pessoal foi utilizado.

## Resumo do caso

- Isca: cobrança urgente de taxa para liberar uma encomenda supostamente retida.
- Veredito: phishing, confiança alta.
- Evidências principais: SPF `fail`, DKIM ausente e DMARC `fail`; remetente, `Reply-To` e `Return-Path` em três domínios diferentes; texto do link imitando o site oficial, com destino em domínio lookalike; urgência artificial com prazo de 2 horas.
- Impacto potencial: coleta de dados pessoais (nome, CPF, endereço) e pagamento Pix de R$ 67,69 para conta do golpista, mesma isca, mesmo valor e mesma marca da campanha real identificada pela ESET em dezembro de 2026, que, nas fontes consultadas, usa páginas falsas e SMS; aqui o vetor e-mail é o cenário de laboratório.

## Publicação segura: defang de indicadores

Nenhum indicador deste repositório é clicável. Todos os domínios, IPs e URLs foram **defanged**, neutralizados, antes da publicação:

- `https` vira `hxxps`, para o endereço não virar link;
- os pontos de domínios e IPs viram `[.]`, como em `correios-taxa-regularizacao[.]example` e `203[.]0[.]113[.]45`;
- o `parse_eml.py` já imprime a saída defanged, então até os prints do terminal nascem seguros para publicar.

Isso é prática padrão de analistas de segurança ao compartilhar indicadores: o leitor consegue identificar e bloquear o indicador, mas ninguém clica por acidente no endereço do golpista a partir do relatório, e a plataforma não transforma o indicador em link. Como a amostra é simulada (domínios `.example` e IPs de documentação), aqui o defang é também uma demonstração do procedimento que eu aplicaria a um caso real.

## Como investiguei

1. Preservação: cópia `.eml` da amostra e hash SHA-256 registrado em [`hashes.txt`](hashes.txt).
2. Triagem de conteúdo: urgência, saudação genérica, pagamento pequeno e divergência entre texto e destino do link.
3. Cabeçalhos: `From`, `Reply-To`, `Return-Path`, cadeia `Received`, `Message-ID` e `X-Mailer` analisados campo a campo.
4. Autenticação: SPF, DKIM e DMARC interpretados a partir do `Authentication-Results`.
5. Link: URL extraída como texto, defanged e decomposta, sem nenhum acesso à página.
6. IOCs: indicadores consolidados em tabela e em [`iocs.csv`](iocs.csv), todos defanged.
7. Resposta recomendada: bloqueio no gateway, busca em outras caixas, verificação de cliques, acionamento do banco/MED do Pix em caso de pagamento e comunicado aos usuários.
8. Automação: [`parse_eml.py`](parse_eml.py), script Python só com biblioteca padrão, extrai cabeçalhos, autenticação e links com defang, sem acessar nenhuma URL; a saída foi conferida contra a leitura manual.

O relatório completo está em [`relatorio-investigacao-phishing.md`](relatorio-investigacao-phishing.md).

## Competências desenvolvidas

- Análise de cabeçalhos de e-mail: leitura da rota (`Received`), identificação de divergências entre remetente exibido, `Reply-To` e `Return-Path`.
- Autenticação de e-mail: interpretação prática de SPF, DKIM e DMARC e do que cada falha significa.
- Análise segura de links: extração e decomposição de URL sem acesso, reconhecimento de domínio lookalike e defang de indicadores.
- Preservação de evidência: trabalho sobre cópia `.eml` com hash SHA-256 registrado.
- Resposta a incidente: veredito com nível de confiança, impacto, contenção e busca por outras cópias do ataque.
- Automação em Python: parsing de `.eml` com a biblioteca padrão (`email`, `html.parser`), comparação texto x destino de link e defang programático de IOCs.
- Mapeamento a frameworks: MITRE ATT&CK T1566.002 (Spearphishing Link) e T1583.001 (domínios lookalike); NIST CSF 2.0 DE.AE, RS.AN, RS.MI e PR.AT; ISO/IEC 27001:2022 controles 5.7, 5.24-5.28, 6.3 e 8.23.
- Camada GRC/LGPD: árvore de decisão de comunicação de incidente à ANPD e aos titulares (Resolução CD/ANPD nº 15/2024: três dias úteis, complementação em até 20 dias úteis), aplicada como mapeamento didático; na simulação, não aplicável por não haver dado pessoal real.
- Comunicação técnica: relatório estruturado para outro analista reproduzir a investigação.

## O que está neste repositório

- `relatorio-investigacao-phishing.md`, relatório completo da investigação
- `hashes.txt`, integridade da evidência (SHA-256)
- `parse_eml.py`, extrator de evidências do `.eml` (somente biblioteca padrão)
- `iocs.csv`, indicadores de comprometimento (defanged)
- `regras-deteccao/`, regra Sigma (`.yml`) sobre logs de DNS/proxy para responder "quem clicou?", com falsos positivos esperados documentados
- `amostra/amostra-simulada.eml`, amostra simulada analisada
- `evidencias/`, print higienizado da execução do script pelo autor (sem usuário, máquina ou caminhos)

## Como reproduzir

```bash
shasum -a 256 amostra/amostra-simulada.eml   # deve bater com hashes.txt
python3 parse_eml.py amostra/amostra-simulada.eml
python3 parse_eml.py amostra/amostra-simulada.eml --json
python3 -m unittest test_parse_eml.py
```

Somente biblioteca padrão, sem acesso à rede: o script lê o `.eml` local e imprime cabeçalhos, domínios, autenticação e links, tudo defanged, sinalizando texto de link diferente do destino e domínios que usam a marca "correios" fora do domínio oficial.

## Limitações

Amostra simulada com domínios `.example`: consultas de reputação e DNS não retornam dados reais, e a página do link não foi acessada por segurança. Em um caso real, os próximos passos seriam WHOIS/idade do domínio, reputação em VirusTotal/urlscan e busca do ataque nos logs do gateway de e-mail.
