#include "loopback_suite.h"
#include "loopback_report.h"

#include <AsconSecure.h>

// Cabecalho interno da biblioteca, incluido de proposito: o teste confere o
// que ela grava na NVS, e para isso usa os mesmos nomes e a mesma janela.
#include <AsconSecureInterno.h>

#include <Arduino.h>
#include <Preferences.h>

#define PEER_ID        1
#define OTHER_PEER_ID  2
#define UNKNOWN_PEER   9

#define TYPICAL_BYTES   23    // mensagem tipica do trabalho
#define TYPICAL_PACKET  (TYPICAL_BYTES + ASCON_SECURE_OVERHEAD)
#define WINDOW_MESSAGES 100   // atravessa tres ou quatro janelas de 32
#define UNTOUCHED       0xA5  // marca do buffer de saida antes de cada recusa
#define TIMING_MESSAGES 320   // dez gravacoes da reserva no emissor
#define SLOW_CALL_MICROS 5000  // acima disto a chamada conta como lenta

#define PHASE_START  0
#define PHASE_REBOOT 1

// Mensagens enviadas depois de cada reinicio. O 0 testa religar sem transmitir,
// o 1 testa cair logo apos a primeira mensagem, e 32 e 33 cercam a janela.
static const uint8_t REBOOT_MESSAGES[] = {5, 0, 1, 32, 33};
#define REBOOT_CYCLES (sizeof(REBOOT_MESSAGES) / sizeof(REBOOT_MESSAGES[0]))

static uint8_t nodeKey[ASCON_SECURE_KEY_BYTES];
static uint8_t nodePrefix[ASCON_SECURE_PREFIX_BYTES];

static uint8_t typicalPayload[TYPICAL_BYTES];
static uint8_t scratch[ASCON_SECURE_MAX_PACKET + 1];
static uint8_t output[ASCON_SECURE_MAX_PAYLOAD];

// Todo pacote emitido passa por noteCounter(), e o acompanhamento atravessa os
// reinicios: e ele que mostra que nenhum contador se repetiu sob a mesma chave.
static bool     counterSeen        = false;
static uint32_t highestCounter     = 0;
static uint32_t emittedPackets     = 0;
static uint32_t counterRegressions = 0;

// ---------------------------------------------------------------------------
// Apoio
// ---------------------------------------------------------------------------

static void fillPayload(uint8_t *out, size_t length, uint8_t seed)
{
  for (size_t i = 0; i < length; i++) {
    out[i] = (uint8_t)(seed + 31 * i + 7);
  }
}

static bool allBytesEqual(const uint8_t *data, size_t length, uint8_t value)
{
  for (size_t i = 0; i < length; i++) {
    if (data[i] != value) { return false; }
  }
  return true;
}

// Decodificacao propria, e nao a da biblioteca, para conferir o formato no ar.
static uint32_t readCounter(const uint8_t *packet)
{
  return ((uint32_t) packet[0] << 24) | ((uint32_t) packet[1] << 16) |
         ((uint32_t) packet[2] << 8)  |  (uint32_t) packet[3];
}

static void noteCounter(uint32_t counter)
{
  if (counterSeen && counter <= highestCounter) {
    counterRegressions++;
  }

  if (!counterSeen || counter > highestCounter) {
    highestCounter = counter;
  }

  counterSeen = true;
  emittedPackets++;
}

static void trackingReset()
{
  counterSeen        = false;
  highestCounter     = 0;
  emittedPackets     = 0;
  counterRegressions = 0;
}

static void trackingPersist()
{
  stateSetUInt("temctr", counterSeen ? 1 : 0);
  stateSetUInt("maxctr", highestCounter);
  stateSetUInt("emit",   emittedPackets);
  stateSetUInt("regr",   counterRegressions);
}

static void trackingRestore()
{
  counterSeen        = stateGetUInt("temctr", 0) == 1;
  highestCounter     = stateGetUInt("maxctr", 0);
  emittedPackets     = stateGetUInt("emit", 0);
  counterRegressions = stateGetUInt("regr", 0);
}

static AsconPacket packBytes(const void *payload, size_t length)
{
  AsconPacket packet = asconSecurePack(payload, length);

  if (packet) {
    noteCounter(readCounter(packet.data));
  }

  return packet;
}

// Recusa completa: o codigo esperado, zero bytes e o resultado inteiro zerado.
static bool isRejected(const AsconBytes &result, AsconSecureStatus expected)
{
  return result.status == expected && result.length == 0 &&
         allBytesEqual(result.data, sizeof(result.data), 0);
}

static bool opens(uint8_t peerId, const AsconBytes &packet)
{
  return asconSecureOpen(peerId, packet.data, packet.length).status == ASCON_SECURE_OK;
}

static bool opensWith(uint8_t peerId, const AsconBytes &packet,
                      const uint8_t *expected, size_t expectedLength)
{
  AsconMessage message = asconSecureOpen(peerId, packet.data, packet.length);

  return message.status == ASCON_SECURE_OK && message.length == expectedLength &&
         memcmp(message.data, expected, expectedLength) == 0;
}

static bool senderHasKey()
{
  Preferences nvs;

  if (!nvs.begin(NVS_SENDER, false)) {
    return false;
  }

  bool present = nvs.isKey(NVS_KEY);
  nvs.end();

  return present;
}

// O teste faz o papel da bancada: le da NVS a chave e o prefixo que o
// provisionamento gravou, para entrega-los ao receptor. Nada e impresso.
static bool loadNodeSecrets()
{
  Preferences nvs;

  if (!nvs.begin(NVS_SENDER, false)) {
    return false;
  }

  bool loaded =
    nvs.isKey(NVS_KEY) && nvs.isKey(NVS_PREFIX) &&
    nvs.getBytesLength(NVS_KEY) == ASCON_SECURE_KEY_BYTES &&
    nvs.getBytesLength(NVS_PREFIX) == ASCON_SECURE_PREFIX_BYTES &&
    nvs.getBytes(NVS_KEY, nodeKey, sizeof(nodeKey)) == sizeof(nodeKey) &&
    nvs.getBytes(NVS_PREFIX, nodePrefix, sizeof(nodePrefix)) == sizeof(nodePrefix);

  nvs.end();

  return loaded;
}

static bool readSenderReserved(uint32_t *reserved)
{
  Preferences nvs;

  if (!nvs.begin(NVS_SENDER, false)) {
    return false;
  }

  bool present = nvs.isKey(NVS_RESERVED);
  *reserved = present ? nvs.getUInt(NVS_RESERVED, 0) : 0;
  nvs.end();

  return present;
}

static bool writeSenderReserved(uint32_t reserved)
{
  Preferences nvs;

  if (!nvs.begin(NVS_SENDER, false)) {
    return false;
  }

  bool written = nvs.putUInt(NVS_RESERVED, reserved) != 0;
  nvs.end();

  return written;
}

static bool removeSenderReserved()
{
  Preferences nvs;

  if (!nvs.begin(NVS_SENDER, false)) {
    return false;
  }

  bool removed = nvs.remove(NVS_RESERVED);
  nvs.end();

  return removed;
}

// Nome sob o qual o receptor guarda o ultimo contador aceito desta chave:
// "c" mais 7 bytes da impressao em hexadecimal. Refeito aqui de forma
// independente; se a biblioteca mudar a regra, o G3.6 acusa.
static void receiverCounterName(char out[16])
{
  static const char digits[] = "0123456789abcdef";
  uint8_t fingerprint[8];

  ascon_interno::keyFingerprint(fingerprint, nodeKey, nodePrefix);

  out[0] = 'c';
  for (int i = 0; i < 7; i++) {
    out[1 + 2 * i] = digits[fingerprint[i] >> 4];
    out[2 + 2 * i] = digits[fingerprint[i] & 0x0F];
  }
  out[15] = '\0';
}

static bool readReceiverCounter(const char *name, uint32_t *counter)
{
  Preferences nvs;

  if (!nvs.begin(NVS_RECEIVER, false)) {
    return false;
  }

  bool present = nvs.isKey(name);
  *counter = present ? nvs.getUInt(name, 0) : 0;
  nvs.end();

  return present;
}

static bool removeReceiverCounter(const char *name)
{
  Preferences nvs;

  if (!nvs.begin(NVS_RECEIVER, false)) {
    return false;
  }

  bool removed = nvs.isKey(name) && nvs.remove(name);
  nvs.end();

  return removed;
}

// Anota o registro que a chave atual vai criar no receptor, para apaga-lo no
// fim. So os registros do teste saem: os de outros nos, numa placa que tambem
// seja gateway, ficam como estavam.
static void rememberReceiverEntry(const char *slot)
{
  char name[16];
  receiverCounterName(name);
  stateSetBytes(slot, name, sizeof(name));
}

static void removeReceiverEntries()
{
  static const char *slots[] = {"rx0", "rx1"};

  for (size_t i = 0; i < 2; i++) {
    char name[16];

    if (stateGetBytes(slots[i], name, sizeof(name)) == sizeof(name)) {
      name[15] = '\0';
      removeReceiverCounter(name);
    }
  }
}

static bool startBothRoles()
{
  return loadNodeSecrets() &&
         asconSecureBegin() == ASCON_SECURE_OK &&
         asconSecureReceiverBegin() == ASCON_SECURE_OK &&
         asconSecureAddPeer(PEER_ID, nodeKey, nodePrefix) == ASCON_SECURE_OK;
}

// ---------------------------------------------------------------------------
// G1 a G6: primeira execucao, sem reinicio
// ---------------------------------------------------------------------------

static void runProvisioningGroup()
{
  reportGroup("G1 Provisionamento e estado inicial (RF-S5, RF-S6)");

  reportCheck(asconSecureFactoryReset() == ASCON_SECURE_OK && !senderHasKey(),
              "G1.1", "estado do emissor apagado");

  reportCheck(asconSecureBegin() == ASCON_SECURE_ERR_NOT_PROVISIONED,
              "G1.2", "Begin numa placa sem chave devolve 'nao provisionada'");

  reportCheck(isRejected(asconSecurePack(typicalPayload, TYPICAL_BYTES), ASCON_SECURE_ERR_NOT_READY),
              "G1.3", "Pack sem chave nao gera nenhum byte");

  reportCheck(asconSecureProvision() == ASCON_SECURE_OK,
              "G1.4", "provisionamento gera a chave na propria placa");

  uint32_t reserved = 0;
  bool     loaded   = loadNodeSecrets();
  bool     hasCount = readSenderReserved(&reserved);

  reportCheck(loaded && hasCount && reserved == COUNTER_WINDOW,
              "G1.5", "chave de 16 B, prefixo de 12 B e reserva inicial de 32 gravados na NVS");

  reportCheck(loaded &&
              !allBytesEqual(nodeKey, sizeof(nodeKey), 0) &&
              !allBytesEqual(nodePrefix, sizeof(nodePrefix), 0),
              "G1.6", "chave e prefixo nao sao nulos");

  uint8_t keyBefore[ASCON_SECURE_KEY_BYTES];
  memcpy(keyBefore, nodeKey, sizeof(keyBefore));

  reportCheck(asconSecureProvision() == ASCON_SECURE_OK && loadNodeSecrets() &&
              memcmp(keyBefore, nodeKey, sizeof(keyBefore)) == 0,
              "G1.7", "provisionar de novo carrega a mesma chave, sem gerar outra");

  rememberReceiverEntry("rx0");

  reportCheck(asconSecureReceiverBegin() == ASCON_SECURE_OK &&
              asconSecureAddPeer(PEER_ID, nodeKey, nodePrefix) == ASCON_SECURE_OK,
              "G1.8", "receptor iniciado e no registrado com a chave copiada");
}

static void runRoundTripGroup()
{
  reportGroup("G2 Caminho normal: Pack no emissor, Open no receptor");

  static const uint16_t sizes[] = {0, 1, 15, 16, 17, 23, 32, 64, ASCON_SECURE_MAX_PAYLOAD};
  const uint32_t sizeCount = sizeof(sizes) / sizeof(sizes[0]);

  uint32_t sized = 0, recovered = 0, counted = 0;
  uint32_t concealed = 0, concealable = 0;
  uint32_t expectedCounter = COUNTER_WINDOW;

  for (uint32_t i = 0; i < sizeCount; i++) {
    size_t length = sizes[i];
    fillPayload(scratch, length, (uint8_t)(3 * i));

    AsconPacket packet = packBytes(scratch, length);

    if (packet.status == ASCON_SECURE_OK && packet.length == length + ASCON_SECURE_OVERHEAD) {
      sized++;
    }

    if (packet.status == ASCON_SECURE_OK && readCounter(packet.data) == expectedCounter) {
      counted++;
    }
    expectedCounter++;

    if (length >= 16) {
      concealable++;
      if (memcmp(packet.data + ASCON_SECURE_COUNTER_BYTES, scratch, length) != 0) {
        concealed++;
      }
    }

    if (opensWith(PEER_ID, packet, scratch, length)) {
      recovered++;
    }
  }

  reportCount(sized, sizeCount, "G2.1", "tamanhos de 0 a 200 B com pacote igual ao payload mais 20 B");
  reportCount(recovered, sizeCount, "G2.2", "pacotes decifrados com o texto original, byte a byte");
  reportCount(counted, sizeCount, "G2.3", "contadores em claro no pacote, de 32 em diante, de 1 em 1");
  reportCount(concealed, concealable, "G2.4", "pacotes cujo texto cifrado difere do texto claro");

  static const char text[] = "temp=23.5C";
  AsconPacket  textPacket  = asconSecurePack(text);
  AsconMessage textMessage = asconSecureOpen(PEER_ID, textPacket.data, textPacket.length);

  if (textPacket.status == ASCON_SECURE_OK) {
    noteCounter(readCounter(textPacket.data));
  }

  reportCheck(textMessage.status == ASCON_SECURE_OK &&
              textMessage.length == strlen(text) &&
              strcmp((const char *) textMessage.data, text) == 0,
              "G2.5", "forma de texto: a mensagem volta igual e terminada em NUL");

  fillPayload(scratch, ASCON_SECURE_MAX_PAYLOAD + 1, 0x11);

  reportCheck(isRejected(asconSecurePack(scratch, ASCON_SECURE_MAX_PAYLOAD + 1), ASCON_SECURE_ERR_BUFFER),
              "G2.6", "payload de 201 B, acima do teto, nao gera pacote");
}

static void runReplayGroup()
{
  reportGroup("G3 Recusa de repeticao no receptor (RF-S9)");

  AsconPacket first = packBytes(typicalPayload, TYPICAL_BYTES);

  reportCheck(opensWith(PEER_ID, first, typicalPayload, TYPICAL_BYTES),
              "G3.1", "pacote novo aceito");

  reportCheck(isRejected(asconSecureOpen(PEER_ID, first.data, first.length), ASCON_SECURE_ERR_REPLAY),
              "G3.2", "o mesmo pacote, reenviado sem alteracao, recusado como repeticao");

  AsconPacket early  = packBytes(typicalPayload, TYPICAL_BYTES);
  AsconPacket middle = packBytes(typicalPayload, TYPICAL_BYTES);
  AsconPacket late   = packBytes(typicalPayload, TYPICAL_BYTES);

  reportCheck(opens(PEER_ID, late),
              "G3.3", "pacote mais novo aceito com dois anteriores ainda nao entregues");

  reportCheck(isRejected(asconSecureOpen(PEER_ID, early.data, early.length), ASCON_SECURE_ERR_REPLAY) &&
              isRejected(asconSecureOpen(PEER_ID, middle.data, middle.length), ASCON_SECURE_ERR_REPLAY),
              "G3.4", "os dois atrasados, de contador menor que o ultimo aceito, recusados");

  AsconPacket next = packBytes(typicalPayload, TYPICAL_BYTES);

  reportCheck(opens(PEER_ID, next),
              "G3.5", "depois das recusas, o pacote seguinte e aceito");

  char     name[16];
  uint32_t stored = 0;
  receiverCounterName(name);

  reportCheck(readReceiverCounter(name, &stored) && stored == readCounter(next.data),
              "G3.6", "ultimo contador aceito gravado na NVS do receptor, sob a impressao da chave");
}

static void runTamperGroup()
{
  reportGroup("G4 Adulteracao do pacote na biblioteca (RF-S8)");

  AsconPacket packet = packBytes(typicalPayload, TYPICAL_BYTES);
  const size_t length = packet.length;

  uint32_t bits = (uint32_t)(length * 8), rejected = 0;

  for (uint32_t bit = 0; bit < bits; bit++) {
    memcpy(scratch, packet.data, length);
    scratch[bit / 8] ^= (uint8_t)(1u << (bit % 8));

    if (isRejected(asconSecureOpen(PEER_ID, scratch, length), ASCON_SECURE_ERR_AUTH)) {
      rejected++;
    }
  }

  reportCount(rejected, bits, "G4.1",
              "inversoes de 1 bit recusadas pela tag, no contador, no texto cifrado e na tag");

  uint32_t truncations = 0, truncated = 0;

  for (size_t cut = 1; cut < length; cut++) {
    AsconSecureStatus expected =
      cut < ASCON_SECURE_OVERHEAD ? ASCON_SECURE_ERR_BUFFER : ASCON_SECURE_ERR_AUTH;

    truncations++;
    if (isRejected(asconSecureOpen(PEER_ID, packet.data, cut), expected)) {
      truncated++;
    }
  }

  reportCount(truncated, truncations, "G4.2", "truncamentos do pacote recusados");

  AsconMessage nothing = asconSecureOpen(PEER_ID, packet.data, 0);

  reportCheck(nothing.status == ASCON_SECURE_EMPTY && nothing.length == 0,
              "G4.3", "pacote de 0 bytes tratado como 'nada chegou', sem mensagem");

  memcpy(scratch, packet.data, length);
  scratch[length] = 0x00;

  reportCheck(isRejected(asconSecureOpen(PEER_ID, scratch, length + 1), ASCON_SECURE_ERR_AUTH),
              "G4.4", "pacote com 1 byte a mais recusado");

  memset(scratch, 0x5A, sizeof(scratch));

  reportCheck(isRejected(asconSecureOpen(PEER_ID, scratch, sizeof(scratch)), ASCON_SECURE_ERR_BUFFER),
              "G4.5", "pacote de 221 B, acima do maximo, recusado");

  reportCheck(isRejected(asconSecureOpen(UNKNOWN_PEER, packet.data, length), ASCON_SECURE_ERR_PEER),
              "G4.6", "pacote atribuido a um no nao registrado recusado");

  size_t outputLength = 77;
  memset(output, UNTOUCHED, sizeof(output));
  memcpy(scratch, packet.data, length);
  scratch[length - 1] ^= 0x01;

  AsconSecureStatus forged = asconSecureUnwrap(PEER_ID, scratch, length, NULL, 0,
                                               output, sizeof(output), &outputLength);

  reportCheck(forged == ASCON_SECURE_ERR_AUTH && outputLength == 0 &&
              allBytesEqual(output, sizeof(output), UNTOUCHED),
              "G4.7", "na recusa por tag, o buffer da aplicacao nao recebe nenhum byte");

  // Entre as inversoes acima estao as dos bits altos do contador. Se uma
  // falsificacao avancasse o estado, o pacote verdadeiro seria recusado aqui.
  reportCheck(opensWith(PEER_ID, packet, typicalPayload, TYPICAL_BYTES),
              "G4.8", "o pacote intacto segue aceito: contador forjado nao bloqueia o no legitimo");

  outputLength = 77;
  memset(output, UNTOUCHED, sizeof(output));

  AsconSecureStatus repeated = asconSecureUnwrap(PEER_ID, packet.data, length, NULL, 0,
                                                 output, sizeof(output), &outputLength);

  reportCheck(repeated == ASCON_SECURE_ERR_REPLAY && outputLength == 0 &&
              allBytesEqual(output, sizeof(output), UNTOUCHED),
              "G4.9", "na recusa por repeticao, o buffer da aplicacao tambem fica intocado");
}

static void runHeaderGroup()
{
  reportGroup("G5 Cabecalho como dado associado, pela camada crua (Wrap e Unwrap)");

  static const uint8_t header[] = {0x40, 0x01, 0x02, 0x03, 0x04, 0x80, 0x2A, 0x00};

  uint8_t packet[TYPICAL_PACKET];
  size_t  packetLength = 0;

  AsconSecureStatus wrapped = asconSecureWrap(typicalPayload, TYPICAL_BYTES,
                                              header, sizeof(header),
                                              packet, sizeof(packet), &packetLength);

  if (wrapped == ASCON_SECURE_OK) {
    noteCounter(readCounter(packet));
  }

  reportCheck(wrapped == ASCON_SECURE_OK && packetLength == TYPICAL_PACKET,
              "G5.1", "Wrap com cabecalho de 8 B: o pacote continua com payload mais 20 B");

  uint8_t altered[sizeof(header)];
  memcpy(altered, header, sizeof(header));
  altered[5] ^= 0x01;

  size_t outputLength = 77;
  memset(output, UNTOUCHED, sizeof(output));

  AsconSecureStatus status = asconSecureUnwrap(PEER_ID, packet, packetLength,
                                               altered, sizeof(altered),
                                               output, sizeof(output), &outputLength);

  reportCheck(status == ASCON_SECURE_ERR_AUTH && outputLength == 0 &&
              allBytesEqual(output, sizeof(output), UNTOUCHED),
              "G5.2", "cabecalho com 1 bit alterado: mensagem recusada");

  status = asconSecureUnwrap(PEER_ID, packet, packetLength, NULL, 0,
                             output, sizeof(output), &outputLength);

  reportCheck(status == ASCON_SECURE_ERR_AUTH && outputLength == 0,
              "G5.3", "cabecalho omitido na recepcao: mensagem recusada");

  status = asconSecureUnwrap(PEER_ID, packet, packetLength, header, sizeof(header),
                             output, sizeof(output), &outputLength);

  reportCheck(status == ASCON_SECURE_OK && outputLength == TYPICAL_BYTES &&
              memcmp(output, typicalPayload, TYPICAL_BYTES) == 0,
              "G5.4", "cabecalho correto: mensagem aceita depois das duas recusas");

  AsconPacket bare = packBytes(typicalPayload, TYPICAL_BYTES);

  status = asconSecureUnwrap(PEER_ID, bare.data, bare.length, header, sizeof(header),
                             output, sizeof(output), &outputLength);

  reportCheck(status == ASCON_SECURE_ERR_AUTH && outputLength == 0,
              "G5.5", "pacote gerado sem cabecalho e apresentado com um: recusado");
}

static void runWindowGroup()
{
  reportGroup("G6 Contador e reserva na NVS, sem reinicio (RF-S7)");

  uint32_t consecutive = 0, ahead = 0, accepted = 0, writes = 0;
  uint32_t previousReserved = 0;

  readSenderReserved(&previousReserved);

  for (uint32_t i = 0; i < WINDOW_MESSAGES; i++) {
    uint32_t before = highestCounter;

    AsconPacket packet  = packBytes(typicalPayload, TYPICAL_BYTES);
    uint32_t    counter = readCounter(packet.data);

    if (packet.status == ASCON_SECURE_OK && counter == before + 1) {
      consecutive++;
    }

    uint32_t reserved = 0;

    if (readSenderReserved(&reserved) && reserved > counter &&
        reserved - counter <= COUNTER_WINDOW) {
      ahead++;
    }

    if (reserved != previousReserved) {
      writes++;
      previousReserved = reserved;
    }

    if (opens(PEER_ID, packet)) {
      accepted++;
    }
  }

  reportCount(consecutive, WINDOW_MESSAGES, "G6.1", "contadores consecutivos, sem salto e sem repeticao");
  reportCount(ahead, WINDOW_MESSAGES, "G6.2",
              "vezes em que o valor gravado na NVS estava acima do contador usado, por no maximo 32");
  reportCount(accepted, WINDOW_MESSAGES, "G6.3", "mensagens aceitas pelo receptor");

  char description[96];
  snprintf(description, sizeof(description),
           "a reserva foi regravada %u vezes em %u mensagens, uma a cada 32",
           (unsigned) writes, (unsigned) WINDOW_MESSAGES);

  reportCheck(writes == WINDOW_MESSAGES / COUNTER_WINDOW ||
              writes == WINDOW_MESSAGES / COUNTER_WINDOW + 1,
              "G6.4", description);
}

// ---------------------------------------------------------------------------
// M1: tempo das chamadas. E medida, nao verificacao: nao entra na contagem.
// ---------------------------------------------------------------------------

static uint32_t plainPackMicros[TIMING_MESSAGES];
static uint32_t savingPackMicros[TIMING_MESSAGES];
static uint32_t acceptedOpenMicros[TIMING_MESSAGES];
static uint32_t refusedOpenMicros[TIMING_MESSAGES];

static void sortAscending(uint32_t *values, size_t count)
{
  for (size_t i = 1; i < count; i++) {
    uint32_t value = values[i];
    size_t   slot  = i;

    while (slot > 0 && values[slot - 1] > value) {
      values[slot] = values[slot - 1];
      slot--;
    }

    values[slot] = value;
  }
}

static void printTimingLine(const char *label, uint32_t *values, size_t count)
{
  if (count == 0) {
    Serial.printf("           %s (  0): nenhuma amostra\n", label);
    return;
  }

  sortAscending(values, count);

  size_t slow = 0;
  while (slow < count && values[count - 1 - slow] > SLOW_CALL_MICROS) {
    slow++;
  }

  Serial.printf("           %s (%3u): min %u us | mediana %u us | max %u us | acima de 5 ms: %u\n",
                label, (unsigned) count, (unsigned) values[0],
                (unsigned) values[count / 2], (unsigned) values[count - 1], (unsigned) slow);
}

// O emissor grava a reserva do contador uma vez a cada 32 mensagens, e o
// receptor grava o ultimo contador a cada mensagem aceita. A recusa por
// repeticao nao grava, e por isso serve de referencia para o Open sem gravacao.
static void runCallTiming()
{
  reportGroup("M1 Tempo da chamada inteira, com e sem gravacao na NVS (medida, nao verificacao)");

  size_t plain = 0, saving = 0, accepted = 0, refused = 0, unexpected = 0;

  for (uint32_t i = 0; i < TIMING_MESSAGES; i++) {
    uint32_t reservedBefore = 0, reservedAfter = 0;
    readSenderReserved(&reservedBefore);

    uint32_t    start    = micros();
    AsconPacket packet   = asconSecurePack(typicalPayload, TYPICAL_BYTES);
    uint32_t    packTime = micros() - start;

    readSenderReserved(&reservedAfter);

    if (packet.status != ASCON_SECURE_OK) {
      unexpected++;
      continue;
    }

    noteCounter(readCounter(packet.data));

    if (reservedAfter != reservedBefore) { savingPackMicros[saving++] = packTime; }
    else                                 { plainPackMicros[plain++]   = packTime; }

    start = micros();
    AsconMessage message  = asconSecureOpen(PEER_ID, packet.data, packet.length);
    uint32_t     openTime = micros() - start;

    if (message.status == ASCON_SECURE_OK) { acceptedOpenMicros[accepted++] = openTime; }
    else                                   { unexpected++; }

    start = micros();
    AsconMessage repeated   = asconSecureOpen(PEER_ID, packet.data, packet.length);
    uint32_t     refuseTime = micros() - start;

    if (repeated.status == ASCON_SECURE_ERR_REPLAY) { refusedOpenMicros[refused++] = refuseTime; }
    else                                            { unexpected++; }
  }

  printTimingLine("Pack sem gravar a reserva ", plainPackMicros, plain);
  printTimingLine("Pack gravando a reserva   ", savingPackMicros, saving);
  printTimingLine("Open aceito, grava        ", acceptedOpenMicros, accepted);
  printTimingLine("Open recusado, nao grava  ", refusedOpenMicros, refused);

  if (unexpected > 0) {
    Serial.printf("           AVISO: %u chamada(s) com resultado inesperado, fora das linhas acima\n",
                  (unsigned) unexpected);
  }
}

// ---------------------------------------------------------------------------
// G7: reinicios
// ---------------------------------------------------------------------------

// Deixa dois pacotes para depois do reinicio: um ja aceito, que tera de ser
// recusado, e um gerado mas nao entregue, que tera de ser aceito uma unica vez.
static void saveReplayProbes()
{
  AsconPacket accepted = packBytes(typicalPayload, TYPICAL_BYTES);

  if (!opens(PEER_ID, accepted)) {
    reportCheck(false, "G7.0", "pacote de sondagem nao foi aceito antes do reinicio");
  }

  AsconPacket pending = packBytes(typicalPayload, TYPICAL_BYTES);

  stateSetBytes("aceito", accepted.data, accepted.length);
  stateSetBytes("pend", pending.data, pending.length);
  stateSetUInt("tempend", pending.status == ASCON_SECURE_OK ? 1 : 0);
}

static void restartBoard(uint32_t nextCycle)
{
  uint32_t reserved = 0;
  readSenderReserved(&reserved);

  stateSetUInt("resv", reserved);
  stateSetUInt("ciclo", nextCycle);
  stateSetUInt("fase", PHASE_REBOOT);

  reportPersist();
  trackingPersist();

  // Por ultimo: e a marca de que este reinicio foi pedido pelo teste. Um
  // reinicio sem ela (botao, abertura do monitor serial) recomeca do zero.
  stateSetUInt("armado", 1);

  Serial.println();
  Serial.println("... reiniciando a placa ...");
  Serial.flush();
  delay(200);

  ESP.restart();

  while (true) {
    delay(1000);
  }
}

static bool cycleCheck(uint32_t cycle, int number, bool passed, const char *description)
{
  char id[12];
  snprintf(id, sizeof(id), "G7.%u.%d", (unsigned)(cycle + 1), number);

  return reportCheck(passed, id, description);
}

static void runRebootCycle(uint32_t cycle)
{
  const uint32_t messages = REBOOT_MESSAGES[cycle];

  char title[112];
  snprintf(title, sizeof(title),
           "G7 Reinicio %u de %u, com %u mensagem(ns) depois dele (RF-S7, RF-S9)",
           (unsigned)(cycle + 1), (unsigned) REBOOT_CYCLES, (unsigned) messages);
  reportGroup(title);

  cycleCheck(cycle, 1, startBothRoles(),
             "emissor e receptor voltam so com o que estava na NVS");

  uint32_t reservedBefore = stateGetUInt("resv", 0);
  uint32_t reservedNow    = 0;

  cycleCheck(cycle, 2, readSenderReserved(&reservedNow) && reservedNow == reservedBefore,
             "reserva do contador igual a de antes do reinicio");

  size_t length = stateGetBytes("aceito", scratch, sizeof(scratch));

  cycleCheck(cycle, 3,
             length > 0 &&
             isRejected(asconSecureOpen(PEER_ID, scratch, length), ASCON_SECURE_ERR_REPLAY),
             "pacote aceito antes do reinicio recusado como repeticao");

  if (stateGetUInt("tempend", 0) == 1) {
    length = stateGetBytes("pend", scratch, sizeof(scratch));

    bool once  = length > 0 &&
                 asconSecureOpen(PEER_ID, scratch, length).status == ASCON_SECURE_OK;
    bool twice = isRejected(asconSecureOpen(PEER_ID, scratch, length), ASCON_SECURE_ERR_REPLAY);

    cycleCheck(cycle, 4, once && twice,
               "pacote gerado antes e entregue depois do reinicio aceito uma unica vez");

    stateSetUInt("tempend", 0);
  }

  if (messages == 0) {
    Serial.println("           nenhuma mensagem enviada neste ciclo: a placa religa e cai de novo");
  }
  else {
    uint32_t highestBefore = highestCounter;
    uint32_t firstCounter  = 0;
    uint32_t delivered     = 0;

    for (uint32_t i = 0; i < messages; i++) {
      uint32_t before = highestCounter;

      AsconPacket packet  = packBytes(typicalPayload, TYPICAL_BYTES);
      uint32_t    counter = readCounter(packet.data);

      if (i == 0) {
        firstCounter = counter;
      }

      bool inOrder = i == 0 || counter == before + 1;

      if (packet.status == ASCON_SECURE_OK && inOrder && opens(PEER_ID, packet)) {
        delivered++;
      }
    }

    cycleCheck(cycle, 5, firstCounter == reservedBefore && firstCounter > highestBefore,
               "primeiro contador apos o reinicio e o valor reservado, acima de todos os ja usados");

    Serial.print("           contadores descartados pelo reinicio: ");
    Serial.println(firstCounter - highestBefore - 1);

    char id[12];
    snprintf(id, sizeof(id), "G7.%u.6", (unsigned)(cycle + 1));
    reportCount(delivered, messages, id, "mensagens novas com contador consecutivo, aceitas pelo receptor");

    saveReplayProbes();
  }

  if (cycle + 1 < REBOOT_CYCLES) {
    restartBoard(cycle + 1);
  }

  char description[112];
  snprintf(description, sizeof(description),
           "nenhum contador repetido ou regressivo em %u pacotes da mesma chave, atraves de %u reinicios",
           (unsigned) emittedPackets, (unsigned) REBOOT_CYCLES);

  reportCheck(counterRegressions == 0 && emittedPackets > 0, "G7.F", description);
}

// ---------------------------------------------------------------------------
// G8 a G10: depois do ultimo reinicio
// ---------------------------------------------------------------------------

static AsconPacket lastPacketOfOldKey;

static void runExhaustionGroup()
{
  reportGroup("G8 Contador perdido e fim do contador (RF-S7)");

  reportCheck(removeSenderReserved() && asconSecureBegin() == ASCON_SECURE_ERR_NVS,
              "G8.1", "sem o contador gravado, o emissor se recusa a iniciar em vez de recomecar do zero");

  reportCheck(isRejected(asconSecurePack(typicalPayload, TYPICAL_BYTES), ASCON_SECURE_ERR_NOT_READY),
              "G8.2", "e nenhum pacote e gerado nesse estado");

  // Leva o contador para dois valores antes do limite, acima de tudo o que
  // esta chave ja usou, de modo que o proprio teste nao repete nonce.
  bool nearEnd = writeSenderReserved(COUNTER_LIMIT - 2) && asconSecureBegin() == ASCON_SECURE_OK;

  AsconPacket secondToLast = packBytes(typicalPayload, TYPICAL_BYTES);
  AsconPacket last         = packBytes(typicalPayload, TYPICAL_BYTES);

  reportCheck(nearEnd &&
              readCounter(secondToLast.data) == COUNTER_LIMIT - 2 &&
              readCounter(last.data) == COUNTER_LIMIT - 1 &&
              opens(PEER_ID, secondToLast) && opens(PEER_ID, last),
              "G8.3", "os dois ultimos contadores validos sao usados e aceitos");

  reportCheck(isRejected(asconSecurePack(typicalPayload, TYPICAL_BYTES), ASCON_SECURE_ERR_EXHAUSTED) &&
              isRejected(asconSecurePack(typicalPayload, TYPICAL_BYTES), ASCON_SECURE_ERR_EXHAUSTED),
              "G8.4", "no limite, o Pack recusa a cifragem em vez de deixar o contador dar a volta");

  reportCheck(asconSecureBegin() == ASCON_SECURE_OK &&
              isRejected(asconSecurePack(typicalPayload, TYPICAL_BYTES), ASCON_SECURE_ERR_EXHAUSTED),
              "G8.5", "a recusa continua depois de o emissor ser iniciado de novo");

  lastPacketOfOldKey = last;
}

static AsconPacket firstPacketOfNewKey;
static AsconPacket sharedPacket;

static void runRekeyGroup()
{
  reportGroup("G9 Troca de chave por novo provisionamento (RF-S5, RF-S6)");

  uint8_t oldKey[ASCON_SECURE_KEY_BYTES];
  uint8_t oldPrefix[ASCON_SECURE_PREFIX_BYTES];
  memcpy(oldKey, nodeKey, sizeof(oldKey));
  memcpy(oldPrefix, nodePrefix, sizeof(oldPrefix));

  reportCheck(asconSecureFactoryReset() == ASCON_SECURE_OK && !senderHasKey(),
              "G9.1", "FactoryReset apaga a chave da NVS do no");

  reportCheck(asconSecureProvision() == ASCON_SECURE_OK && loadNodeSecrets() &&
              memcmp(oldKey, nodeKey, sizeof(oldKey)) != 0 &&
              memcmp(oldPrefix, nodePrefix, sizeof(oldPrefix)) != 0,
              "G9.2", "o novo provisionamento gera chave e prefixo diferentes dos anteriores");

  // Chave nova, contador novo: a unicidade do nonce vale por chave.
  trackingReset();
  rememberReceiverEntry("rx1");

  reportCheck(asconSecureAddPeer(PEER_ID, nodeKey, nodePrefix) == ASCON_SECURE_OK,
              "G9.3", "o receptor recebe a chave nova no mesmo numero de no");

  reportCheck(isRejected(asconSecureOpen(PEER_ID, lastPacketOfOldKey.data, lastPacketOfOldKey.length),
                         ASCON_SECURE_ERR_AUTH),
              "G9.4", "pacote cifrado com a chave antiga recusado");

  firstPacketOfNewKey = packBytes(typicalPayload, TYPICAL_BYTES);

  reportCheck(readCounter(firstPacketOfNewKey.data) == COUNTER_WINDOW &&
              opensWith(PEER_ID, firstPacketOfNewKey, typicalPayload, TYPICAL_BYTES),
              "G9.5", "com a chave nova o contador recomeca em 32 e o pacote e aceito");

  bool registered = asconSecureAddPeer(OTHER_PEER_ID, nodeKey, nodePrefix) == ASCON_SECURE_OK;

  sharedPacket = packBytes(typicalPayload, TYPICAL_BYTES);

  reportCheck(registered && opens(PEER_ID, sharedPacket) &&
              isRejected(asconSecureOpen(OTHER_PEER_ID, sharedPacket.data, sharedPacket.length),
                         ASCON_SECURE_ERR_REPLAY),
              "G9.6", "a mesma chave em dois numeros de no divide um unico historico de repeticao");
}

static void runErasedReceiverGroup()
{
  reportGroup("G10 Limite documentado: registro do receptor apagado");

  char name[16];
  receiverCounterName(name);

  reportCheck(removeReceiverCounter(name),
              "G10.1", "o registro de repeticao desta chave existia na NVS e foi apagado");

  bool restarted = asconSecureReceiverBegin() == ASCON_SECURE_OK &&
                   asconSecureAddPeer(PEER_ID, nodeKey, nodePrefix) == ASCON_SECURE_OK;

  reportCheck(restarted && opens(PEER_ID, sharedPacket),
              "G10.2", "sem o registro, um pacote antigo volta a ser aceito, como o texto registra");

  reportCheck(isRejected(asconSecureOpen(PEER_ID, sharedPacket.data, sharedPacket.length),
                         ASCON_SECURE_ERR_REPLAY) &&
              isRejected(asconSecureOpen(PEER_ID, firstPacketOfNewKey.data, firstPacketOfNewKey.length),
                         ASCON_SECURE_ERR_REPLAY),
              "G10.3", "uma unica vez, e os pacotes anteriores a ele seguem recusados");
}

static void cleanBoard()
{
  reportGroup("Limpeza");

  removeReceiverEntries();

  reportCheck(asconSecureFactoryReset() == ASCON_SECURE_OK && !senderHasKey(),
              "L.1", "chave de teste apagada: a placa termina sem provisionamento");
}

// ---------------------------------------------------------------------------
// Fluxo
// ---------------------------------------------------------------------------

static void printHeader()
{
  Serial.println();
  Serial.println("=== AsconSecure: teste em laco fechado (emissor e receptor na mesma placa) ===");
  Serial.println("Sem radio: os bytes que saem do Pack sao entregues direto ao Open.");
  Serial.print("Placa: ");
  Serial.print(ESP.getChipModel());
  Serial.print(" rev ");
  Serial.print(ESP.getChipRevision());
  Serial.print(", ");
  Serial.print(getCpuFrequencyMhz());
  Serial.print(" MHz | ESP-IDF ");
  Serial.println(ESP.getSdkVersion());
}

// Espera o comando de inicio. Serve para o monitor serial ja estar aberto
// quando o teste comeca, e para ninguem apagar por engano a chave de um no em
// uso: nesse caso a palavra pedida e outra.
static void waitForStart(bool keyWillBeErased)
{
  const char *word = keyWillBeErased ? "APAGAR" : "I";

  size_t   matched    = 0;
  uint32_t lastPrompt = 0;
  bool     prompted   = false;

  while (word[matched] != '\0') {
    if (!prompted || millis() - lastPrompt > 8000) {
      Serial.println();

      if (keyWillBeErased) {
        Serial.println("ATENCAO: esta placa ja tem uma chave AsconSecure gravada.");
        Serial.println("O teste APAGA a chave e o contador. Depois dele a placa precisa ser");
        Serial.println("provisionada de novo e o receptor precisa do bloco novo.");
        Serial.println("Se esta placa e um no em uso, NAO continue.");
        Serial.println("Para apagar e iniciar, envie a palavra APAGAR.");
      }
      else {
        Serial.println("Envie a letra I para iniciar. O teste leva menos de um minuto e");
        Serial.println("reinicia a placa sozinho algumas vezes. Nao feche o monitor serial.");
      }

      lastPrompt = millis();
      prompted   = true;
    }

    while (Serial.available() > 0 && word[matched] != '\0') {
      char received = (char) toupper(Serial.read());

      if (received == word[matched]) { matched++; }
      else                           { matched = (received == word[0]) ? 1 : 0; }
    }

    delay(20);
  }

  Serial.println();
}

static void runFromScratch()
{
  bool ownsKey = stateGetUInt("dono", 0) == 1;

  waitForStart(senderHasKey() && !ownsKey);

  // Sobras de uma tentativa interrompida.
  removeReceiverEntries();
  stateClear();
  stateSetUInt("dono", 1);

  fillPayload(typicalPayload, TYPICAL_BYTES, 0x42);

  runProvisioningGroup();
  runRoundTripGroup();
  runReplayGroup();
  runTamperGroup();
  runHeaderGroup();
  runWindowGroup();
  runCallTiming();

  saveReplayProbes();
  restartBoard(0);
}

void loopbackSuiteRun()
{
  printHeader();

  bool resuming = stateGetUInt("fase", PHASE_START) == PHASE_REBOOT &&
                  stateGetUInt("armado", 0) == 1;

  if (!resuming) {
    if (stateGetUInt("fase", PHASE_START) != PHASE_START) {
      Serial.println("A placa reiniciou fora de hora no meio do teste. Recomecando do zero.");
    }

    runFromScratch();   // termina reiniciando a placa
  }

  stateSetUInt("armado", 0);

  reportRestore();
  trackingRestore();
  fillPayload(typicalPayload, TYPICAL_BYTES, 0x42);

  runRebootCycle(stateGetUInt("ciclo", 0));   // so retorna depois do ultimo reinicio

  runExhaustionGroup();
  runRekeyGroup();
  runErasedReceiverGroup();
  cleanBoard();

  reportSummary();

  stateClear();

  Serial.println();
  Serial.println("Copie este log inteiro, desde a linha '=== AsconSecure', para o arquivo de resultados.");
}
