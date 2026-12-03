// Teste em laco fechado da biblioteca AsconSecure: emissor e receptor na mesma
// placa, sem radio. ATENCAO: apaga a chave AsconSecure da placa. Ver o README
// da pasta asconsecure-validation.

#include "loopback_suite.h"

void setup()
{
  Serial.begin(115200);
  delay(300);

  loopbackSuiteRun();
}

void loop()
{
  delay(1000);
}
