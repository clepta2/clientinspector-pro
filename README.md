# ClientInspector Pro — inspeção da própria conexão

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

API pública (Cloudflare Worker, JavaScript) que devolve dados **da conexão de quem chama**: IP público (IPv4/IPv6), geolocalização aproximada de borda, ASN/provedor, protocolo/TLS, User-Agent interpretado (navegador, sistema, dispositivo) e um score heurístico simples da conexão.

Host vivo: `https://clientinspector-pro-api.clepta2.workers.dev`

## Uso

Sem chave: não é preciso cadastro nem `x-api-key`. Chave enviada é ignorada e **não** eleva limite nem plano.

```bash
curl https://clientinspector-pro-api.clepta2.workers.dev/
curl https://clientinspector-pro-api.clepta2.workers.dev/health
```

- `GET /` — JSON com IP, geolocalização, conexão/ASN/TLS, navegador/SO/dispositivo e score da própria conexão.
- `POST /` — mesmo retorno; corpo JSON opcional de até 16 KB.
- `GET /health` — `{ "ok": true, "status": "online" }`.
- Só a própria conexão: pedir o IP de outra pessoa (`?ip=...` diferente do seu) responde `400`. Não há consulta de IP de terceiro.

## Limites e antiabuso

- Teto fixo de **90 requisições/minuto por IP**, igual com ou sem chave.
- Respostas trazem `X-RateLimit-Limit`, `X-RateLimit-Remaining`, `X-RateLimit-Reset` (expostos via `Access-Control-Expose-Headers`) e `Cache-Control: no-store`.
- Método fora de `GET`/`HEAD`/`POST`/`OPTIONS` responde `405` com `Allow`. Corpo acima de 16 KB responde `413`. Acima do teto, `429` com `Retry-After`.

## Privacidade e limites do dado

- A resposta contém dados da sua própria conexão (IP, cidade/região aproximadas, coordenadas aproximadas de borda, ASN, User-Agent). Trate como dado pessoal: não grave nem compartilhe sem necessidade e base legal.
- Geolocalização por IP é aproximada (cidade/região do provedor, não endereço nem GPS) e o score é heurística simples (ex.: IP de datacenter/VPN), **não** prova de fraude nem de identidade. Não use sozinho para bloquear cadastro, compra ou acesso de ninguém — falso positivo é esperado (VPN, rede corporativa, IP compartilhado).
- Esta API não está ligada a nenhum cadastro e não promete decisão automática sobre pessoas.

## Desenvolvimento

```bash
npm test   # node test.js
```

O `worker.js` deste repositório é a fonte do Worker; o SDK fica em `clientinspector-pro.js`. Antes de publicar uma nova versão, confira o comportamento no host vivo (métodos, tetos e headers acima).

## Licença

MIT — veja [LICENSE](LICENSE). Copyright (c) 2026 clepta2.
