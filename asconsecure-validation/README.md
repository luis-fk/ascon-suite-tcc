# Teste em laço fechado da biblioteca AsconSecure

Testa a lógica que a biblioteca `ascon-lora` acrescenta em volta do Ascon-128a:
o contador, a reserva na memória não volátil (NVS), a recusa de repetições e o
comportamento após reinício. O algoritmo em si é coberto por `kat-validation`,
`aead-validation` e `benchmark-validation`.

O emissor e o receptor rodam **na mesma placa**. Os bytes que saem do `Pack`
são entregues direto ao `Open`, sem rádio, porque para a biblioteca o enlace é
só um transporte de bytes. Uma placa basta, e serve tanto a Heltec (ESP32-S3)
quanto o ESP32 clássico.

**Estado:** executado na Heltec (ESP32-S3) em 26/11/2026, com 81 de 81
verificações aprovadas. O log está em
`AsconSecure_Loopback/loopback-results-heltec.txt`. No ESP32 clássico o teste
foi compilado e não foi executado.

## Atenção antes de gravar

O teste **apaga a chave AsconSecure da placa** e termina com ela sem
provisionamento. Numa placa que já tem chave ele para e pede a palavra
`APAGAR`. Se a placa for um nó em uso, não continue: depois do teste ela
precisa ser provisionada de novo e o receptor precisa do bloco novo.

Na NVS do receptor o teste só cria e apaga os registros das chaves que ele
mesmo gerou. Registros de outros nós, numa placa que também seja *gateway*,
ficam como estavam.

## Como rodar

1. Instale as duas bibliotecas como descrito em `ascon-lora/README.md`
   (`Arduino/libraries/ASCON` e `Arduino/libraries/AsconSecure`).
2. Abra `AsconSecure_Loopback/AsconSecure_Loopback.ino` na IDE do Arduino.
3. Escolha a placa, **Heltec WiFi LoRa 32(V3)** ou **DOIT ESP32 DEVKIT V1**,
   e grave.
4. Abra o monitor serial em **115200**. Abrir o monitor reinicia a placa, e por
   isso o teste só começa quando recebe o comando.
5. Envie a letra `I`. O teste leva menos de um minuto e reinicia a placa cinco
   vezes sozinho. **Não feche o monitor** nem aperte o botão de reset: um
   reinício fora de hora faz o teste recomeçar do zero.
6. Copie o log inteiro, da linha `=== AsconSecure` até o resumo, para
   `AsconSecure_Loopback/loopback-results-heltec.txt` ou
   `loopback-results-esp32.txt`.

O resultado esperado é `Verificacoes : 81/81 aprovadas`. Qualquer linha
`[FALHA]` diz qual verificação não passou.

## O que é verificado

| Grupo | O que confere | Requisito |
|---|---|---|
| G1 | Sem chave nada é cifrado. O provisionamento gera chave, prefixo e reserva inicial, e não gera outra chave se já existe uma | RF-S5, RF-S6 |
| G2 | `Pack` e `Open` em nove tamanhos, de 0 a 200 bytes. Pacote com 20 bytes a mais, contador em claro e crescente, texto recuperado byte a byte, teto de 200 bytes | |
| G3 | Pacote repetido recusado. Pacotes atrasados, de contador menor que o último aceito, recusados. Último contador gravado na NVS do receptor | RF-S9 |
| G4 | Os 344 bits de um pacote de 43 bytes invertidos um a um, truncamentos, acréscimo, tamanho acima do máximo e nó desconhecido, todos recusados sem escrever no *buffer* da aplicação. Depois disso o pacote intacto ainda é aceito, o que mostra que um contador forjado não bloqueia o nó legítimo | RF-S8 |
| G5 | Cabeçalho autenticado como dado associado pelas funções `Wrap` e `Unwrap`. Cabeçalho alterado ou omitido faz a mensagem ser recusada | RF-S8 |
| G6 | Cem mensagens seguidas com contador consecutivo. O valor gravado na NVS fica sempre acima do contador usado, e a gravação ocorre uma vez a cada 32 mensagens | RF-S7 |
| G7 | Cinco reinícios, com 5, 0, 1, 32 e 33 mensagens depois de cada um. O contador recomeça do valor reservado, acima de todos os já usados. Um pacote aceito antes do reinício é recusado depois. Um pacote gerado antes e entregue depois é aceito uma única vez | RF-S7, RF-S9 |
| G8 | Sem o contador gravado, o emissor não inicia. No fim do contador de 32 bits a cifragem é recusada em vez de o valor dar a volta | RF-S7 |
| G9 | Novo provisionamento gera chave diferente, e pacotes da chave antiga são recusados. A mesma chave registrada em dois números de nó divide um único histórico de repetição | RF-S5, RF-S6 |
| G10 | Limite documentado. Com o registro do receptor apagado, um pacote antigo volta a ser aceito uma única vez | |

O reinício do G7 é um reinício por *software* (`ESP.restart()`). Ele descarta a
memória RAM como uma queda de energia, mas não interrompe uma gravação da
*flash* pela metade.

Entre o G6 e o G7 o log traz o bloco M1, que não é verificação. Ele mede, em
320 mensagens, o tempo de `Pack` e de `Open` com e sem gravação na NVS, e conta
as chamadas acima de 5 ms.

## O que este teste não cobre

- Queda de energia no meio de uma gravação da NVS.
- O rádio e a perda de pacotes no enlace.
- Duas tarefas chamando a biblioteca ao mesmo tempo.
- A qualidade da entropia do gerador de chave.
- O sigilo da chave na memória da placa.
- Tempo, memória e energia, que são medidos em `benchmark-validation`.

## Arquivos

| Arquivo | Papel |
|---|---|
| `AsconSecure_Loopback.ino` | Ponto de entrada |
| `loopback_suite.cpp` | Os grupos de teste e o fluxo entre os reinícios |
| `loopback_report.cpp` | Contagem das verificações e o estado do teste, guardado na NVS para atravessar os reinícios |
