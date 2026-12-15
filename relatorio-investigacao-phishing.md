# Relatório de investigação — e-mail de phishing (taxa falsa de encomenda)

> **Status:** investigação concluída em 15/12/2026. A amostra foi congelada em 14/12/2026, o hash oficial foi calculado pelo autor e registrado em `hashes.txt`, e a evidência da execução do `parse_eml.py` pelo autor está em `evidencias/parse-eml-terminal.png`.
>
> **Transparência:** análise assistida por IA, executada e validada pelo autor — hash da evidência, execução do script na própria máquina e conferência da saída contra a leitura dos cabeçalhos. A seção 11 lista o que validei por conta própria e consigo explicar sem consultar nada.
>
> **Amostra:** e-mail simulado de laboratório imitando o golpe da taxa de regularização de encomenda. Todos os domínios usam `.example` e os IPs são de faixas de documentação (198[.]51[.]100[.]0/24 e 203[.]0[.]113[.]0/24, aqui sempre defanged). Nenhum link foi acessado e nenhum dado pessoal real foi utilizado.

## 1. Resumo executivo

E-mail se passando pelos Correios cobra taxa de R$ 67,69 via Pix para liberar encomenda supostamente retida, com prazo de 2 horas. **Veredito: phishing, confiança alta.** O conjunto de evidências — SPF `fail`, DKIM ausente, DMARC `fail` por falta de alinhamento, remetente/`Reply-To`/`Return-Path` em três domínios diferentes, domínio lookalike e link cujo texto imita o site oficial mas aponta para outro domínio — não é compatível com envio legítimo.

Contexto: em dezembro de 2026, a ESET identificou campanha real com páginas falsas de rastreamento dos Correios cobrando cerca de R$ 67 via Pix de quem esperava compras da Black Friday (três páginas confirmadas e outros 12 endereços suspeitos); a Serasa descreve a mesma isca com taxa entre R$ 57,65 e R$ 76,51 via Pix. Nas fontes consultadas, os vetores documentados são páginas falsas e SMS — esta amostra usa a **mesma isca, o mesmo valor e a mesma marca**, com o e-mail como vetor de laboratório, sem afirmar que a campanha real usa e-mail. Correios e Receita Federal não enviam link de pagamento por e-mail/SMS/WhatsApp; tributo real é consultado e pago no site/app oficial, na área Minhas Importações.

## 2. Ambiente e método

- Evidência: cópia `.eml` da amostra congelada, trabalhada como texto; nenhum clique, nenhuma resposta, nenhum anexo (a amostra não tem anexo).
- Integridade: SHA-256 `53717f33dbae03211516d43ea90ed2fdfb7d3ad49dad522bce93ad642bc4b8bb` registrado em `hashes.txt`, calculado pelo autor após o congelamento da amostra.
- Ferramentas: leitura manual dos cabeçalhos, `parse_eml.py` (Python, somente biblioteca padrão, sem acesso à rede) para extração e conferência, e analisador de cabeçalho apenas com a amostra simulada.
- Todos os indicadores neste relatório estão **defanged** (`hxxps://`, `[.]`) para publicação segura.

## 3. Linha do tempo

| Momento | Evento |
|---|---|
| 14/12/2026 09:12 -03 | Data/hora declarada no cabeçalho `Date` da amostra |
| 14/12/2026 | Amostra congelada (versão final) |
| 14/12/2026 15:34 -03 | Passo 1 concluído: hash SHA-256 calculado pelo autor na máquina dele e registrado em `hashes.txt` |
| 14/12/2026 | Passo 2 concluído: triagem de conteúdo (seção 4.1), feita com apoio de IA a pedido do autor |
| 14/12/2026 | Passo 3 (análise de cabeçalhos, seções 4.2–4.3) feita com apoio de IA a pedido do autor; `parse_eml.py` executado pelo autor em 15/12/2026, print em `evidencias/parse-eml-terminal.png` |
| 15/12/2026 | Passo 4 concluído: análise do link sem acesso (seções 4.4–4.5), feita com apoio de IA a pedido do autor |
| 15/12/2026 | Passo 5 concluído: tabela de IOCs consolidada e conferida contra o `iocs.csv` (8 indicadores defanged) |
| 15/12/2026 | Passo 6 concluído: veredito (phishing, confiança alta), impacto por cenário e resposta recomendada |
| 15/12/2026 | Passo 7: relatório e README finalizados para publicação |

## 4. Evidências

### 4.1 Conteúdo (engenharia social)

- **Urgência e aversão à perda:** assunto com "URGENTE", devolução "hoje" e prazo de 2 horas.
- **Expectativa:** a isca pressupõe uma entrega aguardada — em época de Black Friday/Natal, a vítima já espera notificação e estranha menos.
- **Ancoragem em valor pequeno:** R$ 67,69 via Pix parece "só uma taxa" diante do valor da compra esperada.
- **Saudação genérica:** "Prezado cliente", sem nome nem código de rastreio válido.
- **Texto do link ≠ destino:** o texto visível cita o domínio oficial (aqui defanged: `www[.]correios[.]com[.]br`), mas o destino é `hxxps://correios-taxa-regularizacao[.]example/pagar?codigo=BR123456789`.

### 4.2 Cabeçalhos

| Campo | Valor (defanged) | Leitura |
|---|---|---|
| `From` | atendimento@correios-entregas[.]example | Domínio lookalike, não o oficial |
| `Reply-To` | suporte-entregas@resposta-rapida[.]example | Resposta iria para outro domínio |
| `Return-Path` | bounce@envios-rapidos[.]example | Terceiro domínio; é o domínio avaliado no SPF |
| `Received` (origem) | 198[.]51[.]100[.]23 | Cliente que submeteu a mensagem ao primeiro servidor |
| `Received` (relay) | 203[.]0[.]113[.]45 | Servidor que entregou ao MX de destino |
| `Message-ID` | 20261214091228.8f3ka91@envios-rapidos[.]example | Domínio diverge do remetente exibido |
| `X-Mailer` | PHPMailer 6.8.0 | Sugere geração por script; sozinho não prova nada (uso legítimo é comum) — pivô fraco, só vale combinado |

A cadeia `Received` é lida de baixo para cima: o último servidor que tocou a mensagem fica no topo.

### 4.3 Autenticação: SPF, DKIM e DMARC

- **SPF = fail.** O SPF é avaliado sobre o domínio do `Return-Path` (`envios-rapidos[.]example`); o relay 203[.]0[.]113[.]45 não está autorizado por ele. Mesmo se passasse, o domínio do SPF não alinharia com o domínio do `From`.
- **DKIM = none.** Sem assinatura criptográfica; para o DMARC, ela precisaria ser de domínio alinhado ao `From`.
- **DMARC = fail (p=none).** DMARC exige SPF **ou** DKIM alinhado ao domínio do `From` (`correios-entregas[.]example`); nenhum dos dois alinha, logo falha. A política `p=none` (monitorar, não rejeitar) é coerente com domínio lookalike controlado pelo atacante — `p=reject` faria sentido se o `From` falsificasse exatamente o domínio oficial, cuja política seria da vítima. Com `p=none`, a entrega é esperada; se um dia houver `reject` com entrega, causas como allowlist ou gateway só marcando são hipóteses a investigar, não fato.

**Por que o alinhamento DMARC falhou (resposta de entrevista):** o DMARC não pergunta apenas "SPF/DKIM passaram?", e sim "passaram para um domínio alinhado ao `From` que o usuário vê?". Aqui o SPF foi avaliado no domínio do `Return-Path`, diferente do `From`, e não há DKIM. Sem nenhum dos dois alinhado, o DMARC falha. E o inverso também importa: atacante que controla o domínio lookalike pode fazer SPF e DKIM passarem no domínio dele — autenticação OK prova que o domínio emissor autorizou o envio, não que o emissor é quem diz ser.

### 4.4 Link

URL extraída como texto, sem acesso: `hxxps://correios-taxa-regularizacao[.]example/pagar?codigo=BR123456789`. Host lookalike com termos de "correios", "taxa" e "regularização"; parâmetro imitando código de rastreio para dar credibilidade. A ESET observou que a página falsa real exibe a mesma cobrança para qualquer código informado — ou seja, o código é cenário, não validação de encomenda, e a ausência de código válido no e-mail é coerente com a fraude. Técnica: domínio lookalike + texto de link falso.

**Como o script identifica texto diferente do destino (resposta de entrevista):** o `parse_eml.py` usa `html.parser` da biblioteca padrão para capturar cada `<a>`: o atributo `href` e o texto visível entre as tags. Depois compara: se o texto cita um domínio (padrão reconhecido por regex) e o host do `href`, extraído com `urllib.parse.urlparse`, não aparece nesse texto, ele sinaliza a divergência. Nenhuma URL é acessada — é só leitura do arquivo local.

### 4.5 Enriquecimento de IOCs — metodologia, não executado

Os domínios `.example` e os IPs de documentação não têm reputação consultável: WHOIS, AbuseIPDB, VirusTotal e urlscan retornariam "sem registros" para esta amostra, e qualquer ASN, provedor ou geolocalização seria fabricação. Em um caso real, o fluxo seria: busca (sem submeter dados internos) do domínio/URL em VirusTotal e urlscan, idade e registrante via WHOIS, reputação do IP de relay, e registros DNS (MX/SPF/DMARC) do domínio do remetente — sempre por consulta passiva, nunca acessando a página.

## 5. IOCs

Os mesmos indicadores estão em `iocs.csv`, todos defanged:

| Tipo | Indicador (defanged) | Observação |
|---|---|---|
| Remetente exibido | atendimento@correios-entregas[.]example | Domínio lookalike (simulação) |
| Reply-To | suporte-entregas@resposta-rapida[.]example | Domínio divergente |
| Return-Path | bounce@envios-rapidos[.]example | Terceiro domínio; avaliado no SPF |
| IP de origem/submissão | 198[.]51[.]100[.]23 | Faixa de documentação |
| IP do relay de envio | 203[.]0[.]113[.]45 | Faixa de documentação |
| URL | hxxps://correios-taxa-regularizacao[.]example/pagar?codigo=BR123456789 | Texto do link imitava o site oficial |
| Assunto | URGENTE: sua encomenda sera devolvida hoje - regularize a taxa | Isca de urgência |
| Message-ID | 20261214091228.8f3ka91@envios-rapidos[.]example | Domínio diverge do remetente |

## 6. Impacto e risco

Se a vítima clicasse: página falsa de rastreamento coletando dados pessoais (nome, CPF, endereço) e pagamento Pix para conta do golpista. Desdobramentos: perda financeira direta, uso dos dados em outros golpes e possível abertura de contas em nome da vítima. Em ambiente corporativo, o mesmo padrão mirando credenciais levaria a comprometimento de conta.

## 7. Resposta recomendada

1. Reportar pelo botão de phishing/encaminhar ao time de segurança e remover das caixas.
2. Bloquear remetente, domínios e URL no gateway de e-mail e no proxy/DNS.
3. Buscar em todas as caixas por assunto, `Message-ID` e domínios dos IOCs; remover cópias entregues.
4. Verificar cliques em logs de proxy/DNS (a regra Sigma em `regras-deteccao/dns_correios_lookalike.yml` cobre essa pergunta: domínio contendo “correios” fora do domínio oficial, em logs de DNS/proxy); quem clicou e/ou inseriu dados: trocar senha, revogar sessões, confirmar MFA e monitorar a conta.
5. Se houve pagamento Pix: acionar o banco imediatamente pelos canais oficiais e pedir o MED (Mecanismo Especial de Devolução); registrar boletim de ocorrência e guardar comprovantes.
6. Comunicado curto aos usuários com o exemplo defanged, reforçado antes de datas de pico de compras (conscientização com calendário).

## 8. Camada GRC

Mapeamento didático, não parecer jurídico.

- **LGPD/ANPD (árvore de decisão):** houve dado pessoal afetado? O incidente pode causar risco ou dano relevante (afetando significativamente interesses/direitos e envolvendo, por exemplo, dado financeiro ou de autenticação)? Se sim, o controlador comunica a ANPD e os titulares em três dias úteis do conhecimento de que o incidente afetou dados pessoais, com complementação em até 20 dias úteis (Resolução CD/ANPD nº 15/2024, arts. 6º e 9º; prazos em dobro para agentes de pequeno porte). Antes de concluir, uma pergunta a mais: o dado está sob responsabilidade do controlador (a empresa)? Se um funcionário informa o CPF pessoal dele num site golpista, fora dos sistemas da empresa, o enquadramento pode mudar — ponto a confirmar com o jurídico/DPO. Independentemente de comunicação, o incidente deve ser **registrado e o registro guardado por pelo menos cinco anos** (Resolução CD/ANPD nº 15/2024), o que conecta com o controle 5.28 de coleta e preservação de evidências. Nesta simulação: não aplicável, pois não há dado pessoal real — o fluxo fica documentado para um caso real.
- **ISO/IEC 27001:2022 (Anexo A):** 5.7 inteligência de ameaças; 5.24–5.28 gestão de incidentes (5.28 coleta de evidências, ligada ao hash); 6.3 conscientização, educação e treinamento; 8.23 filtragem web.
- **NIST CSF 2.0:** DE.AE (análise de eventos), DE.CM (monitoramento — a regra Sigma), RS.MA (gestão do incidente), RS.AN (análise), RS.CO (comunicação), RS.MI (mitigação), PR.AT (conscientização).
- **MITRE ATT&CK:** T1566.002 (Spearphishing Link), T1598.003 (Phishing for Information: Spearphishing Link — a coleta de CPF/endereço), T1204.001 (User Execution: Malicious Link, se houvesse clique), T1583.001 (Acquire Infrastructure: Domains — o lookalike).
- **Lições aprendidas e donos de ação (RACI simples):** gateway de e-mail (bloqueio e busca retroativa — time de segurança), detecção de clique (SOC), comunicação a usuários (segurança + comunicação interna), decisão LGPD (DPO/encarregado com jurídico).

## 9. Evidências

- `evidencias/parse-eml-terminal.png` — execução do `parse_eml.py` pelo autor sobre a amostra congelada; a saída confirma os três domínios divergentes, SPF `fail`, DKIM `none`, DMARC `fail` e o link com texto citando domínio diferente do destino, em concordância com a leitura manual dos cabeçalhos.
- `hashes.txt` — SHA-256 da amostra, calculado pelo autor antes da análise.
- `iocs.csv` — os 8 indicadores da seção 5, defanged, em formato reutilizável.

## 10. Limitações

Amostra simulada com domínios `.example` e IPs de documentação: sem reputação externa consultável, sem acesso à página do link (por segurança) e sem logs reais de gateway/proxy. Os resultados de autenticação foram construídos para o laboratório (infraestrutura do atacante mal configurada); campanhas reais frequentemente apresentam SPF/DKIM válidos no domínio lookalike, o que não muda o veredito quando o domínio é falso.

## 11. O que eu validei por conta própria

Análise assistida por IA exige separar o que a ferramenta sugeriu do que eu conferi. Estes são os itens que executei e consigo explicar sem consultar nada:

1. Calculei o SHA-256 da amostra congelada na minha máquina (`shasum -a 256`) e registrei em `hashes.txt` antes da análise.
2. Executei o `parse_eml.py` sobre a amostra e conferi a saída contra a leitura manual dos cabeçalhos — três domínios divergentes, SPF `fail`, DKIM `none`, DMARC `fail`.
3. Sei explicar por que o DMARC falhou: nenhum SPF/DKIM alinhado ao domínio do `From`.
4. Sei explicar como o script detecta texto de link diferente do destino, sem acessar a URL.
5. Conferi que todos os indicadores publicados estão defanged e que nenhum link do repositório é clicável para o indicador.
6. Sei dizer o que a simulação **não** prova: sem reputação externa consultável para domínios `.example`, o enriquecimento ficou como metodologia, não como resultado.

## 12. Por que não é e-mail legítimo (hipótese alternativa)

Hipótese testada: comunicado verdadeiro dos Correios com autenticação mal configurada. Ela explicaria SPF/DMARC falhando, mas é derrubada pelo conjunto: cobrança via Pix em link externo (Correios/Receita não cobram assim), texto do link prometendo o domínio oficial com destino lookalike, prazo de 2 horas com ameaça de devolução, saudação genérica sem código válido e três domínios divergentes entre remetente, resposta e retorno. Erro de configuração não produz link que mente sobre o destino.

### Peso das evidências

| Peso | Evidência | Por quê |
|---|---|---|
| Forte | Texto do link ≠ destino; domínio lookalike | Incompatível com envio legítimo |
| Forte | SPF `fail` + DKIM ausente + DMARC `fail` sem alinhamento | O e-mail não prova a identidade que exibe |
| Média | Três domínios divergentes (`From`/`Reply-To`/`Return-Path`) | Infraestrutura fragmentada, típica de golpe |
| Média | Urgência de 2 horas + saudação genérica | Engenharia social, mas também aparece em marketing agressivo |
| Fraca | `X-Mailer: PHPMailer` | Uso legítimo é comum; só vale como pivô combinado |
| Fraca | Falta de acentuação | Sinal de descuido, não de fraude por si só |

## 13. Vieses explorados e previsão (hipótese)

| Viés | Gatilho no e-mail | Contramedida de conscientização |
|---|---|---|
| Autoridade | Marca Correios/Receita e linguagem oficial | Conferir sempre no site/app oficial, nunca pelo link recebido |
| Expectativa (pós-compra) | Vítima aguarda entrega de Black Friday/Natal | Notificação esperada não é notificação verificada |
| Aversão à perda | “Devolvida hoje”, prazo de 2 horas | Prazo curto é sinal de golpe, não de urgência real |
| Ancoragem em valor pequeno | R$ 67,69 parece “só uma taxa” | Valor baixo não reduz o risco: o dano maior é o dado coletado |
| Previsibilidade sazonal | Campanha em pico de compras e entregas | Reforçar o comunicado antes das datas de pico |

O valor também é calibrado: a faixa de R$ 57–77 é baixa o bastante para parecer taxa e alta o bastante para compensar em escala; a ESET alerta ainda para variações do valor durante o processo, sugerindo ajuste para extrair mais da vítima.

**Previsão, rotulada como hipótese:** como a isca se apoia em picos de compra e a campanha foi identificada em novembro, antes da Black Friday, é plausível reaparição no Natal, na janela de entregas de janeiro e em picos seguintes de consumo (ex.: Dia do Consumidor, em março), com variações de marca (transportadoras e marketplaces). É inferência sobre comportamento de consumo a partir das fontes citadas, não fato confirmado — e é a base para reforçar o comunicado da seção 7 antes dessas datas.

## Fontes

- ESET/WeLiveSecurity — "Golpe da taxa de liberação: sites falsos dos Correios cobram Pix por encomenda" (dez/2026).
- Serasa — "Golpe da entrega falsa: como identificar e se proteger".
- Resolução CD/ANPD nº 15/2024 — Regulamento de Comunicação de Incidente de Segurança.
