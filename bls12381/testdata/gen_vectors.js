// Dumps BLS12-381 reference vectors from the circuits feat/bls12381 host code.
const path = require("path");
// Path to test/host in a checkout of iden3/circuits@feat/bls12381. Override with
// CIRCUITS_HOST, or pass the circuits checkout as the first argument.
const HOST = process.env.CIRCUITS_HOST ||
    (process.argv[2] ? path.join(process.argv[2], "test", "host") : path.resolve("test", "host"));
const { buildPoseidonFor } = require(path.join(HOST, "poseidon.js"));
const { buildTwistedEdwardsFor } = require(path.join(HOST, "babyjub.js"));
const { buildEddsaFor } = require(path.join(HOST, "eddsa.js"));
const { terminateCurves } = require(path.join(HOST, "curves.js"));
const { JUBJUB } = require(path.join(HOST, "jubjub.js"));

const hex = (u8) => Buffer.from(u8).toString("hex");

(async () => {
  const out = { curve: "bls12381" };
  const F = (await buildPoseidonFor("bls12381")).F;
  out.q = F.p.toString();

  // ---- Poseidon ----
  const pos = await buildPoseidonFor("bls12381");
  const pm1 = F.p - 1n;
  const posVecs = [];
  for (let n = 1; n <= 16; n++) {
    const seq = [], zeros = [], max = [];
    for (let i = 0; i < n; i++) { seq.push(BigInt(i + 1)); zeros.push(0n); max.push(pm1); }
    for (const inputs of [seq, zeros, max]) {
      posVecs.push({ inputs: inputs.map(String), out: F.toObject(pos(inputs)).toString() });
    }
  }
  out.poseidon = posVecs;

  // Poseidon with initState and multi-output
  out.poseidonState = [];
  for (const [inputs, st] of [[[1n], 7n], [[1n, 2n], 0n], [[1n,2n,3n], 123456789n], [[pm1, 5n], pm1]]) {
    out.poseidonState.push({ inputs: inputs.map(String), initState: st.toString(),
      out: F.toObject(pos(inputs, st)).toString() });
  }
  out.poseidonMultiOut = [];
  for (const [inputs, nOut] of [[[1n,2n], 3], [[1n,2n,3n,4n], 5], [[9n], 2]]) {
    const r = pos(inputs, 0n, nOut);
    out.poseidonMultiOut.push({ inputs: inputs.map(String), nOut,
      out: r.map((e) => F.toObject(e).toString()) });
  }

  // ---- Jubjub params ----
  out.jubjub = {
    a: JUBJUB.a.toString(), d: JUBJUB.d.toString(),
    generator: JUBJUB.Generator.map(String),
    base8: JUBJUB.Base8.map(String),
    order: JUBJUB.order.toString(), subOrder: JUBJUB.subOrder.toString(),
  };

  // ---- point arithmetic + packing ----
  const J = await buildTwistedEdwardsFor("bls12381");
  const obj = (P) => [F.toObject(P[0]).toString(), F.toObject(P[1]).toString()];
  const scalars = ["0","1","2","3","8","12345678901234567890",
    (JUBJUB.subOrder - 1n).toString(), (JUBJUB.subOrder - 2n).toString(),
    JUBJUB.subOrder.toString(), "340282366920938463463374607431768211455"];
  out.mul = scalars.map((k) => {
    const P = J.mulPointEscalar(J.Base8, BigInt(k));
    return { k, point: obj(P), packed: hex(J.packPoint(P)) };
  });
  const A = J.mulPointEscalar(J.Base8, 3n), B = J.mulPointEscalar(J.Base8, 5n);
  out.add = [{ a: obj(A), b: obj(B), sum: obj(J.addPoint(A, B)) },
             { a: obj(A), b: obj(A), sum: obj(J.addPoint(A, A)) }];

  // ---- EdDSA ----
  const e = await buildEddsaFor("bls12381");
  const keys = ["0001020304050607080900010203040506070809000102030405060708090001",
                "00".repeat(32), "11".repeat(32), "ff".repeat(32)];
  const msgs = ["0", "1", "1234", "123456789012345678901234567890",
                (F.p - 1n).toString()];
  out.eddsa = [];
  for (const k of keys) {
    const prv = Buffer.from(k, "hex");
    const pub = e.prv2pub(prv);
    const entry = { prv: k, pub: obj(pub), pubPacked: hex(J.packPoint(pub)), sigs: [] };
    for (const m of msgs) {
      const msg = F.e(BigInt(m));
      const sig = e.signPoseidon(prv, msg);
      entry.sigs.push({ msg: m, R8: obj(sig.R8), S: sig.S.toString(),
        packed: hex(e.packSignature(sig)),
        verifies: e.verifyPoseidon(msg, sig, pub) });
    }
    out.eddsa.push(entry);
  }
  process.stdout.write(JSON.stringify(out, null, 1));
  await terminateCurves();
})().catch((err) => { console.error(err); process.exit(1); });
