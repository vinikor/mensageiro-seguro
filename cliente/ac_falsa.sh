#!/bin/sh
set -eu
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
  -keyout /tmp/fake.key -out /tmp/fake.pem -subj "/CN=AC Falsa" -days 1 2>/dev/null
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
  -keyout /tmp/falso.key -subj "/CN=alice" -out /tmp/falso.csr 2>/dev/null
openssl x509 -req -in /tmp/falso.csr -CA /tmp/fake.pem -CAkey /tmp/fake.key \
  -CAcreateserial -out /tmp/falso.pem -days 1 2>/dev/null
curl -sS --cacert /troca/raiz.pem --cert /tmp/falso.pem --key /tmp/falso.key \
  https://mensageiro.lab:8443/saude || echo "(conexão recusada)"