const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');

const shaPath = path.join(__dirname, '../web/sha256.js');
const SHA256 = fs.existsSync(shaPath) ? require(shaPath) : undefined;

// Detects incorrect compression, padding, streaming boundaries and length tracking.
test('incremental SHA256 agrees with Node for padding and chunk boundaries', () => {
  assert.equal(typeof SHA256, 'function', 'incremental SHA256 must exist');
  for (const length of [0, 1, 55, 56, 63, 64, 65, 127, 128, 1024, 4194305]) {
    const data = Buffer.alloc(length);
    for (let i = 0; i < length; i++) data[i] = (i * 37 + 19) & 255;
    const expected = crypto.createHash('sha256').update(data).digest('hex');
    for (const stride of [1, 63, 65536]) {
      if (length > 1024 && stride === 1) continue;
      const hash = new SHA256();
      for (let at = 0; at < length; at += stride) hash.update(data.subarray(at, at + stride));
      assert.equal(hash.hex(), expected, `length=${length}, stride=${stride}`);
      assert.equal(hash.hex(), expected, 'digest must be repeatable without mutation');
    }
  }
});

test('SHA256 accepts byte views without hashing bytes outside the view', () => {
  assert.equal(typeof SHA256, 'function', 'incremental SHA256 must exist');
  const source = new TextEncoder().encode('prefixabcpostfix');
  assert.equal(new SHA256().update(source.subarray(6, 9)).hex(),
    'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
});

const appPath = path.join(__dirname, '../web/app.js');
const app = fs.existsSync(appPath) ? require(appPath) : {};
const digest = data => crypto.createHash('sha256').update(data).digest('hex');
function transferFixture(bytes, start = 0, loseResponse = false) {
  let saved = Buffer.from(bytes.subarray(0, start));
  let lost = false;
  let finishHash = null;
  const file = new Blob([bytes]);
  file.name = 'семья.mov'; file.lastModified = 1234;
  const shape = () => ({id:'upload-one',name:file.name,offset:saved.length,status:'receiving',chunkSize:127});
  const api = async (url, options = {}) => {
    if (url === '/api/uploads') return shape();
    assert.equal(options.resumeKey, 'a'.repeat(64), 'every upload-specific request carries secret');
    if (url.endsWith('/finish')) {
      finishHash = options.json.sha256;
      assert.equal(finishHash, digest(bytes), 'final hash includes resumed prefix');
      assert.deepEqual(saved, bytes, 'published bytes equal original');
      return {...shape(),status:'complete',sha256:finishHash,savedName:file.name};
    }
    if (url.includes('/chunk?offset=')) {
      const offset = Number(url.split('=')[1]);
      const body = Buffer.from(options.body);
      assert.equal(offset, saved.length, 'reconciled offset must be used');
      assert.equal(options.headers['X-Chunk-SHA256'], digest(body));
      saved = Buffer.concat([saved, body]);
      if (loseResponse && !lost) { lost = true; throw new TypeError('connection lost after commit'); }
      return {offset:saved.length};
    }
    return shape();
  };
  return {file, api, getFinishHash:()=>finishHash};
}

test('resuming hashes the entire file including acknowledged prefix', async () => {
  assert.equal(typeof app.transferFile, 'function', 'transfer engine must exist');
  const bytes = crypto.randomBytes(1027);
  const fixture = transferFixture(bytes, 311);
  const result = await app.transferFile(fixture.file, fixture.api, {
    resumeKey:'a'.repeat(64), fingerprint:'fingerprint', wait:async()=>{}
  });
  assert.equal(result.sha256, digest(bytes));
});

test('lost chunk response reconciles server offset without duplicating bytes', async () => {
  assert.equal(typeof app.transferFile, 'function', 'transfer engine must exist');
  const bytes = crypto.randomBytes(981);
  const fixture = transferFixture(bytes, 0, true);
  const result = await app.transferFile(fixture.file, fixture.api, {
    resumeKey:'a'.repeat(64), fingerprint:'fingerprint', wait:async()=>{}
  });
  assert.equal(result.sha256, digest(bytes));
});

test('empty files are finalized with the SHA256 of zero bytes', async () => {
  assert.equal(typeof app.transferFile, 'function', 'transfer engine must exist');
  const fixture = transferFixture(Buffer.alloc(0));
  const result = await app.transferFile(fixture.file, fixture.api, {
    resumeKey:'a'.repeat(64), fingerprint:'fingerprint', wait:async()=>{}
  });
  assert.equal(result.sha256, 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855');
});

test('wrong server checksum never reports a successful transfer', async () => {
  assert.equal(typeof app.transferFile, 'function', 'transfer engine must exist');
  const fixture = transferFixture(Buffer.from('hello'));
  const api = async (url, options) => {
    const answer = await fixture.api(url, options);
    return url.endsWith('/finish') ? {...answer,sha256:'0'.repeat(64)} : answer;
  };
  await assert.rejects(app.transferFile(fixture.file, api, {
    resumeKey:'a'.repeat(64), fingerprint:'fingerprint', wait:async()=>{}
  }), /контрольная сумма/i);
});

test('fingerprint hashes metadata plus the first and last 64 KiB samples', async () => {
  const data=crypto.randomBytes(100000);
  const file=new Blob([data],{type:'video/quicktime'});file.name='original.mov';file.lastModified=1234;
  const expected=crypto.createHash('sha256')
    .update(JSON.stringify(['original.mov',100000,1234,'video/quicktime']))
    .update(data.subarray(0,65536)).update(data.subarray(100000-65536)).digest('hex');
  assert.equal(await app.fingerprintFile(file),expected);
});

test('paused upload never continues into finalization', async () => {
  const fixture=transferFixture(crypto.randomBytes(500));
  const controller=new AbortController();
  await assert.rejects(app.transferFile(fixture.file,fixture.api,{
    resumeKey:'a'.repeat(64),fingerprint:'fingerprint',signal:controller.signal,wait:async()=>{},
    onProgress(event){if(event.offset>0)controller.abort();}
  }),{name:'AbortError'});
  assert.equal(fixture.getFinishHash(),null);
});

test('authentication failure is not treated as a retryable connection problem', async () => {
  const file=new Blob(['hello']);file.name='x.txt';
  let calls=0;
  const api=async()=>{calls++;throw Object.assign(new Error('Session expired'),{status:401});};
  await assert.rejects(app.transferFile(file,api,{resumeKey:'a'.repeat(64),fingerprint:'fingerprint',wait:async()=>{}}),/Session expired/);
  assert.equal(calls,1);
});

test('finish conflict while server verifies polls until the verified file is complete', async () => {
  const fixture=transferFixture(crypto.randomBytes(500));
  let finishing=false,polls=0,finished;
  const api=async(url,options)=>{
    if(url.endsWith('/finish')){
      finished=await fixture.api(url,options);finishing=true;
      throw Object.assign(new Error('Verification in progress'),{status:409,code:'verifying'});
    }
    if(finishing&&url==='/api/uploads/upload-one'){
      polls++;
      return polls<3?{...finished,status:'verifying',sha256:undefined}:finished;
    }
    return fixture.api(url,options);
  };
  const result=await app.transferFile(fixture.file,api,{
    resumeKey:'a'.repeat(64),fingerprint:'fingerprint',wait:async()=>{}
  });
  assert.equal(result.status,'complete');assert.equal(polls,3);
});
