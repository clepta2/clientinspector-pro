import worker from './worker.js';

console.log('🧪 Iniciando Bateria de Testes do ClientInspector Pro (IP & User-Agent)...\n');

let pass = 0;
function assert(cond, msg) {
  if (cond) {
    pass++;
    console.log(`  ✅ ${msg}`);
  } else {
    console.error(`  ❌ FALHA: ${msg}`);
    throw new Error(msg);
  }
}

// 1. Teste de Detecção de IP
const reqIp = new Request('https://api.test/api/meu-ip', {
  headers: {
    'cf-connecting-ip': '200.189.12.34',
    'user-agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/128.0.0.0 Safari/537.36'
  }
});
const resIp = await worker.fetch(reqIp);
assert(resIp.status === 200, 'Endpoint /api/meu-ip responde 200 OK');
const bodyIp = await resIp.json();
assert(bodyIp.ok === true, 'JSON de resposta com ok: true');
assert(bodyIp.ip.endereco === '200.189.12.34', 'IP capturado corretamente do header cf-connecting-ip');
assert(bodyIp.navegador.nome === 'Google Chrome' || bodyIp.navegador.nome.includes('Chrome'), 'Decodifica navegador Chrome');
assert(bodyIp.sistemaOperacional.nome === 'Windows', 'Decodifica SO Windows');

// 2. Teste em formato texto puro (curl ip)
const reqTxt = new Request('https://api.test/api/ip?format=text', {
  headers: { 'cf-connecting-ip': '177.18.29.40' }
});
const resTxt = await worker.fetch(reqTxt);
assert(resTxt.status === 200, 'Formato texto responde 200 OK');
const textIp = await resTxt.text();
assert(textIp.trim() === '177.18.29.40', 'Devolve IP em texto puro para cURL');

// 3. Teste de Inspeção de Dispositivo Real / Hardware
const reqHw = new Request('https://api.test/api/dispositivo', {
  method: 'POST',
  headers: {
    'Content-Type': 'application/json',
    'user-agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64)'
  },
  body: JSON.stringify({
    cores: 8,
    ramGb: 8,
    screenWidth: 1920,
    screenHeight: 1080,
    touchPoints: 0,
    gpuRenderer: 'ANGLE (Intel UHD Graphics 620)'
  })
});
const resHw = await worker.fetch(reqHw);
assert(resHw.status === 200, 'Endpoint /api/dispositivo responde 200 OK');
const bodyHw = await resHw.json();
assert(bodyHw.dispositivo.tipo === 'Notebook / Computador Desktop', 'Identifica como Notebook / Computador Desktop');
assert(bodyHw.hardwareReal.processadorCores === 8, 'Registra 8 núcleos de CPU');
assert(bodyHw.hardwareReal.gpu.renderer.includes('Intel UHD'), 'Registra GPU Intel UHD');

// 4. Teste Forense de Foto (Detecção de Photoshop)
const reqFotoEdit = new Request('https://api.test/api/foto/forense', {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify({
    exif: {
      make: 'Adobe Systems',
      model: 'Reprocessed Document',
      software: 'Adobe Photoshop 2025 (Windows)'
    }
  })
});
const resFotoEdit = await worker.fetch(reqFotoEdit);
assert(resFotoEdit.status === 200, 'Endpoint /api/foto/forense responde 200 OK');
const bodyFotoEdit = await resFotoEdit.json();
assert(bodyFotoEdit.isEditado === true, 'Detecta imagem editada em software gráfico');
assert(bodyFotoEdit.tipo === 'ADULTERADO_EDITOR_GRAFICO', 'Classifica como ADULTERADO_EDITOR_GRAFICO');

console.log(`\n🎉 Todos os ${pass} testes do ClientInspector Pro passaram com 100% de sucesso!`);

// 5. Antiabuso: 405 com Allow, chave falsa não eleva, teto de corpo, IP de terceiro
const ipTeste = (n) => ({ 'cf-connecting-ip': `198.51.100.${n}`, 'user-agent': 'Mozilla/5.0' });
for (const metodo of ['PUT', 'DELETE', 'PATCH']) {
  const res = await worker.fetch(new Request('https://api.test/', { method: metodo, headers: ipTeste(10) }));
  assert(res.status === 405, `${metodo} responde 405`);
  assert((res.headers.get('allow') || '').includes('GET'), `${metodo} devolve Allow`);
}
const resFake = await worker.fetch(new Request('https://api.test/', {
  headers: { ...ipTeste(11), 'x-api-key': 'cli_pro_chavefalsa123456', Authorization: 'Bearer cli_master_chavefalsa' }
}));
assert(resFake.status === 200, 'Chave falsa não bloqueia leitura da própria conexão');
assert(resFake.headers.get('x-ratelimit-limit') === '90', 'Chave falsa mantém teto de 90/min (sem elevação)');
assert((resFake.headers.get('access-control-expose-headers') || '').includes('X-RateLimit-Limit'), 'Expõe headers de cota ao navegador');
assert(resFake.headers.get('x-ratelimit-remaining') !== null && resFake.headers.get('x-ratelimit-reset') !== null, 'Devolve Remaining/Reset');
const resGrande = await worker.fetch(new Request('https://api.test/', {
  method: 'POST', headers: { ...ipTeste(12), 'Content-Type': 'application/json' },
  body: JSON.stringify({ x: 'a'.repeat(20000) })
}));
assert(resGrande.status === 413, 'Corpo acima de 16 KB responde 413');
const resOutroIp = await worker.fetch(new Request('https://api.test/?ip=8.8.8.8', { headers: ipTeste(13) }));
assert(resOutroIp.status === 400, 'Consulta de IP de terceiro responde 400');
const resHealth = await worker.fetch(new Request('https://api.test/health', { headers: ipTeste(14) }));
assert(resHealth.status === 200 && (await resHealth.json()).status === 'online', '/health responde online');
const resOptions = await worker.fetch(new Request('https://api.test/', { method: 'OPTIONS', headers: ipTeste(15) }));
assert(resOptions.status === 204, 'OPTIONS responde 204');
console.log(`\nAntiabuso OK (${pass} asserts no total).`);
