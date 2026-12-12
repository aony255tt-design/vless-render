const http = require('http');
const net = require('net');
const { WebSocketServer } = require('ws');
const DEFAULT_UUID = '303e6d53-3d69-4512-986c-f1f5525cf2e5';
const userID = process.env.UUID || DEFAULT_UUID;
const PORT = process.env.PORT || 10000;
function vlessLink(host) {
  return `vless://${userID}@${host}:443?encryption=none&security=tls&sni=${host}&fp=chrome&type=ws&host=${host}&path=%2F${userID}%3Fed%3D2048#vless-node-render`;
}
function clashYaml(host) {
  return 'mixed-port: 7890\nallow-lan: false\nmode: rule\nlog-level: info\nproxies:\n  - name: vless-node-render\n    type: vless\n    server: ' + host + '\n    port: 443\n    uuid: ' + userID + '\n    alterId: 0\n    cipher: auto\n    tls: true\n    servername: ' + host + '\n    network: ws\n    ws-opts:\n      path: /' + userID + '?ed=2048\n      headers:\n        Host: ' + host + '\nproxy-groups:\n  - name: PROXY\n    type: select\n    proxies:\n      - vless-node-render\nrules:\n  - MATCH,PROXY\n';
}
function stringify(arr, offset = 0) {
  const byteToHex = [];
  for (let i = 0; i < 256; ++i) byteToHex.push((i + 256).toString(16).slice(1));
  const segments = [4, 2, 2, 2, 6];
  let result = '';
  for (let i = 0; i < segments.length; i++) {
    for (let j = 0; j < segments[i]; j++) result += byteToHex[arr[offset++]];
    if (i < segments.length - 1) result += '-';
  }
  return result.toLowerCase();
}
function base64ToArrayBuffer(base64Str) {
  if (!base64Str) return { earlyData: null, error: null };
  try {
    base64Str = base64Str.replace(/-/g, '+').replace(/_/g, '/');
    const decode = Buffer.from(base64Str, 'base64');
    return { earlyData: decode.buffer.slice(decode.byteOffset, decode.byteOffset + decode.byteLength), error: null };
  } catch (error) { return { earlyData: null, error }; }
}
function processVlessHeader(vlessBuffer, userID) {
  if (vlessBuffer.byteLength < 24) return { hasError: true, message: 'invalid data' };
  const version = new Uint8Array(vlessBuffer.slice(0, 1));
  const uuidBytes = new Uint8Array(vlessBuffer.slice(1, 17));
  const uuidStr = stringify(uuidBytes);
  const uuids = userID.includes(',') ? userID.split(',') : [userID];
  if (!uuids.some((u) => uuidStr === u.trim().toLowerCase())) return { hasError: true, message: 'invalid user' };
  const optLength = new Uint8Array(vlessBuffer.slice(17, 18))[0];
  const command = new Uint8Array(vlessBuffer.slice(18 + optLength, 18 + optLength + 1))[0];
  let isUDP = false;
  if (command === 1) isUDP = false;
  else if (command === 2) isUDP = true;
  else return { hasError: true, message: 'command ' + command + ' is not supported' };
  const portIndex = 18 + optLength + 1;
  const portRemote = new DataView(vlessBuffer.slice(portIndex, portIndex + 2)).getUint16(0);
  let addressIndex = portIndex + 2;
  const addressType = new Uint8Array(vlessBuffer.slice(addressIndex, addressIndex + 1))[0];
  let addressLength = 0, addressValueIndex = addressIndex + 1, addressValue = '';
  if (addressType === 1) { addressLength = 4; addressValue = new Uint8Array(vlessBuffer.slice(addressValueIndex, addressValueIndex + addressLength)).join('.'); }
  else if (addressType === 2) { addressLength = new Uint8Array(vlessBuffer.slice(addressValueIndex, addressValueIndex + 1))[0]; addressValueIndex += 1; addressValue = new TextDecoder().decode(vlessBuffer.slice(addressValueIndex, addressValueIndex + addressLength)); }
  else if (addressType === 3) { addressLength = 16; const dv = new DataView(vlessBuffer.slice(addressValueIndex, addressValueIndex + addressLength)); const parts = []; for (let i = 0; i < 8; i++) parts.push(dv.getUint16(i * 2).toString(16)); addressValue = parts.join(':'); }
  else return { hasError: true, message: 'invalid addressType ' + addressType };
  if (!addressValue) return { hasError: true, message: 'addressValue is empty' };
  return { hasError: false, addressRemote: addressValue, addressType, portRemote, rawDataIndex: addressValueIndex + addressLength, vlessVersion: version, isUDP };
}
async function handleDNSQuery(chunk, ws, vlessResponseHeader) {
  let index = 0, first = true;
  const tasks = [];
  while (index < chunk.byteLength) {
    const len = new DataView(chunk.buffer, chunk.byteOffset + index, 2).getUint16(0);
    const query = chunk.slice(index + 2, index + 2 + len);
    const isFirst = first; first = false;
    tasks.push((async () => {
      const resp = await fetch('https://1.1.1.1/dns-query', { method: 'POST', headers: { 'Content-Type': 'application/dns-message', 'Accept': 'application/dns-message' }, body: query });
      const dnsResult = new Uint8Array(await resp.arrayBuffer());
      const sizeBuf = new Uint8Array([(dnsResult.byteLength >> 8) & 255, dnsResult.byteLength & 255]);
      if (ws.readyState === 1) {
        if (isFirst) ws.send(Buffer.concat([Buffer.from(vlessResponseHeader), Buffer.from(sizeBuf), Buffer.from(dnsResult)]));
        else ws.send(Buffer.concat([Buffer.from(sizeBuf), Buffer.from(dnsResult)]));
      }
    })());
    index += 2 + len;
  }
  await Promise.all(tasks);
}
const server = http.createServer((req, res) => {
  const url = new URL(req.url, 'http://' + req.headers.host);
  const host = url.hostname;
  if (url.searchParams.has('clash')) { res.writeHead(200, { 'Content-Type': 'text/yaml; charset=utf-8' }); res.end(clashYaml(host)); return; }
  if (url.pathname === '/' + userID || url.pathname === '/sub') { res.writeHead(200, { 'Content-Type': 'text/plain; charset=utf-8' }); res.end(vlessLink(host) + '\n'); return; }
  res.writeHead(200, { 'Content-Type': 'text/plain; charset=utf-8' });
  res.end('vless-node-render is running.\n\nVLESS: ' + vlessLink(host) + '\n\nClash subscription: https://' + host + '/' + userID + '?clash\n');
});
const wss = new WebSocketServer({ noServer: true });
server.on('upgrade', (req, socket, head) => {
  wss.handleUpgrade(req, socket, head, (ws) => {
    let remote = null, isDns = false, closed = false;
    const safeClose = () => { if (!closed) { closed = true; try { ws.close(); } catch {} try { remote && remote.destroy(); } catch {} } };
    const handleChunk = async (chunk) => {
      try {
        const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
        if (isDns) { await handleDNSQuery(new Uint8Array(buf), ws, new Uint8Array([0, 0])); return; }
        if (remote) { remote.write(buf); return; }
        const res = processVlessHeader(new Uint8Array(buf), userID);
        if (res.hasError) throw new Error(res.message);
        if (res.isUDP) {
          if (res.portRemote === 53) { isDns = true; await handleDNSQuery(new Uint8Array(buf.slice(res.rawDataIndex)), ws, new Uint8Array([res.vlessVersion[0], 0])); return; }
          throw new Error('UDP proxy only supports DNS port 53');
        }
        const vlessResponseHeader = new Uint8Array([res.vlessVersion[0], 0]);
        const rawClientData = buf.slice(res.rawDataIndex);
        remote = net.connect(res.portRemote, res.addressRemote, () => { remote.write(rawClientData); });
        let first = true;
        remote.on('data', (data) => {
          if (ws.readyState !== 1) return;
          if (first) { first = false; ws.send(Buffer.concat([Buffer.from(vlessResponseHeader), data])); }
          else ws.send(data);
        });
        remote.on('close', safeClose);
        remote.on('error', safeClose);
      } catch { safeClose(); }
    };
    // early data from sec-websocket-protocol
    const early = req.headers['sec-websocket-protocol'] || '';
    ws.on('message', (data) => handleChunk(data));
    ws.on('close', safeClose);
    ws.on('error', safeClose);
    if (early) {
      const { earlyData, error } = base64ToArrayBuffer(early);
      if (!error && earlyData) handleChunk(Buffer.from(earlyData));
    }
  });
});
server.listen(PORT, () => console.log('listening on ' + PORT));
