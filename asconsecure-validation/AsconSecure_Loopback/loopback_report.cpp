#include "loopback_report.h"

#include <Preferences.h>

#define TEST_NAMESPACE "as-teste"

static uint32_t passedTotal = 0;
static uint32_t failedTotal = 0;

void halt(const char *reason)
{
  Serial.println();
  Serial.print("TESTE INTERROMPIDO: ");
  Serial.println(reason);
  Serial.flush();

  while (true) {
    delay(1000);
  }
}

uint32_t stateGetUInt(const char *key, uint32_t fallback)
{
  Preferences nvs;

  if (!nvs.begin(TEST_NAMESPACE, false)) {
    halt("nao abriu a NVS do teste");
  }

  uint32_t value = nvs.isKey(key) ? nvs.getUInt(key, fallback) : fallback;
  nvs.end();

  return value;
}

void stateSetUInt(const char *key, uint32_t value)
{
  Preferences nvs;

  if (!nvs.begin(TEST_NAMESPACE, false) || nvs.putUInt(key, value) == 0) {
    halt("nao gravou o estado do teste na NVS");
  }

  nvs.end();
}

size_t stateGetBytes(const char *key, void *out, size_t capacity)
{
  Preferences nvs;

  if (!nvs.begin(TEST_NAMESPACE, false)) {
    halt("nao abriu a NVS do teste");
  }

  size_t length = 0;

  if (nvs.isKey(key) && nvs.getBytesLength(key) <= capacity) {
    length = nvs.getBytes(key, out, capacity);
  }

  nvs.end();

  return length;
}

void stateSetBytes(const char *key, const void *data, size_t length)
{
  Preferences nvs;

  if (!nvs.begin(TEST_NAMESPACE, false) || nvs.putBytes(key, data, length) != length) {
    halt("nao gravou o estado do teste na NVS");
  }

  nvs.end();
}

void stateClear()
{
  Preferences nvs;

  if (!nvs.begin(TEST_NAMESPACE, false) || !nvs.clear()) {
    halt("nao apagou o estado do teste na NVS");
  }

  nvs.end();
}

void reportRestore()
{
  passedTotal = stateGetUInt("ok", 0);
  failedTotal = stateGetUInt("falha", 0);
}

void reportPersist()
{
  stateSetUInt("ok", passedTotal);
  stateSetUInt("falha", failedTotal);
}

void reportGroup(const char *title)
{
  Serial.println();
  Serial.print("--- ");
  Serial.println(title);
}

static void printVerdict(bool passed, const char *id)
{
  if (passed) { passedTotal++; }
  else        { failedTotal++; }

  Serial.print(passed ? "  [ OK  ] " : "  [FALHA] ");
  Serial.print(id);

  // Alinha as descricoes: os identificadores tem de 4 a 6 caracteres.
  for (size_t width = strlen(id); width < 7; width++) {
    Serial.print(' ');
  }
}

bool reportCheck(bool passed, const char *id, const char *description)
{
  printVerdict(passed, id);
  Serial.println(description);

  return passed;
}

bool reportCount(uint32_t passed, uint32_t total, const char *id, const char *description)
{
  bool all = total > 0 && passed == total;

  printVerdict(all, id);
  Serial.print(passed);
  Serial.print('/');
  Serial.print(total);
  Serial.print(' ');
  Serial.println(description);

  return all;
}

void reportSummary()
{
  uint32_t total = passedTotal + failedTotal;

  Serial.println();
  Serial.println("=== Resumo ===");
  Serial.print("Verificacoes : ");
  Serial.print(passedTotal);
  Serial.print('/');
  Serial.print(total);
  Serial.println(" aprovadas");
  Serial.println();

  if (failedTotal == 0 && total > 0) {
    Serial.println(">>> ASCONSECURE OK: caminho normal, repeticao, adulteracao, contador e reinicio conferidos <<<");
  }
  else {
    Serial.print(">>> FALHA em ");
    Serial.print(failedTotal);
    Serial.println(" verificacao(oes): ver as linhas [FALHA] acima <<<");
  }
}
