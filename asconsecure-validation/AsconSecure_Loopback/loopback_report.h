#ifndef LOOPBACK_REPORT_H
#define LOOPBACK_REPORT_H

#include <Arduino.h>

// Estado do proprio teste, num namespace da NVS separado dos da biblioteca. E
// o que permite reiniciar a placa no meio e continuar de onde parou.
uint32_t stateGetUInt(const char *key, uint32_t fallback);
void     stateSetUInt(const char *key, uint32_t value);
size_t   stateGetBytes(const char *key, void *out, size_t capacity);
void     stateSetBytes(const char *key, const void *data, size_t length);
void     stateClear();

// Para tudo: uma falha ao gravar o estado do teste deixaria a retomada sem
// sentido, e seguir adiante produziria falhas que nao sao da biblioteca.
void halt(const char *reason);

// Totais de verificacoes, que atravessam os reinicios.
void reportRestore();
void reportPersist();

void reportGroup(const char *title);
bool reportCheck(bool passed, const char *id, const char *description);
bool reportCount(uint32_t passed, uint32_t total, const char *id, const char *description);
void reportSummary();

#endif
