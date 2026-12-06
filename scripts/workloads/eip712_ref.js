// Usage: node eip712_ref.js <dir with node_modules/ethers (6.17.0, `npm install --ignore-scripts ethers@6.17.0`)> <typed.json>.
// Independent reference for the expect_digest values of workloads/ethereum-eip712.jsonl.
// Prints name, digest per example (ethers TypedDataEncoder).
const { createRequire } = require('module');
const req = createRequire(process.argv[2] + '/package.json');
const { TypedDataEncoder, hashMessage } = req('ethers');
const fs = require('fs');
const items = JSON.parse(fs.readFileSync(process.argv[3], 'utf8'));
for (const it of items) {
  const td = it.typed_data;
  const types = Object.assign({}, td.types);
  delete types.EIP712Domain;
  console.log(it.name, TypedDataEncoder.hash(td.domain, types, td.message));
}
console.log('hashMessage-qstate', hashMessage('qstate synthetic withdrawal approval #7'));
