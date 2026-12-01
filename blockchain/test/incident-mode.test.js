import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";
import { ethers } from "ethers";

const provider = new ethers.JsonRpcProvider("http://127.0.0.1:8545");
const load = async (name) => JSON.parse(
  await readFile(new URL(`../artifacts/contracts/${name}.sol/${name}.json`, import.meta.url)),
);
const digest = (value) => ethers.sha256(ethers.toUtf8Bytes(value));
const recordId = (kind, contentHash) => ethers.sha256(ethers.concat([ethers.toBeHex(kind, 1), contentHash]));

async function fixture() {
  const root = await provider.getSigner(0);
  const alice = await provider.getSigner(1);
  const bob = await provider.getSigner(2);
  const artifact = await load("AgentTrustRegistry");
  const registry = await new ethers.ContractFactory(artifact.abi, artifact.bytecode, root).deploy();
  await registry.waitForDeployment();
  const hashes = { root: digest("ROOT_AUTHORIZER"), alice: digest("Agent_A"), bob: digest("Agent_B") };
  for (const [hash, signer] of [[hashes.root, root], [hashes.alice, alice]]) {
    await (await registry.registerAgent(hash, await signer.getAddress())).wait();
  }
  const now = Number((await provider.getBlock("latest")).timestamp);
  const permission = digest("CREATE_ORDER");
  const credential = digest("alice-credential");
  await (await registry.issueCredential(recordId(1, credential), hashes.alice, await alice.getAddress(),
    await root.getAddress(), permission, permission, now, now + 3600, credential)).wait();
  return { root, alice, bob, registry, hashes, now, permission, credential };
}

test("incident mode freezes new authority but keeps revocation and evidence open", async () => {
  const { root, alice, bob, registry, hashes, now, permission, credential } = await fixture();
  assert.equal(await registry.paused(), false);

  await assert.rejects(registry.connect(alice).pause("not yours"), /ROOT_ONLY/);
  await assert.rejects(registry.pause(""), /INVALID_REASON/);
  await assert.rejects(registry.pause("x".repeat(281)), /INVALID_REASON/);
  await assert.rejects(registry.unpause(), /NOT_PAUSED/);

  const reason = "Agent_A signing key suspected compromised";
  const receipt = await (await registry.pause(reason)).wait();
  const entered = receipt.logs.map((log) => registry.interface.parseLog(log)).find((e) => e?.name === "IncidentModeEntered");
  assert.equal(entered.args.reason, reason);
  assert.equal(entered.args.reasonHash, ethers.keccak256(ethers.toUtf8Bytes(reason)));
  assert.equal(await registry.paused(), true);
  assert.ok((await registry.pausedAt()) > 0n);
  await assert.rejects(registry.pause("again"), /ALREADY_PAUSED/);

  // Every path that creates authority is frozen...
  await assert.rejects(registry.registerAgent(hashes.bob, await bob.getAddress()), /REGISTRY_PAUSED/);
  const another = digest("alice-second");
  await assert.rejects(registry.issueCredential(recordId(1, another), hashes.alice, await alice.getAddress(),
    await root.getAddress(), digest("REFUND"), ethers.ZeroHash, now, now + 3600, another), /REGISTRY_PAUSED/);
  const delegation = digest("alice-to-root");
  await assert.rejects(registry.anchorDelegation(recordId(2, delegation), hashes.alice, hashes.root, permission,
    delegation), /REGISTRY_PAUSED/);

  // ...while evidence and revocation keep working, so responders can act.
  const action = digest("incident-note");
  await (await registry.anchorActionHash(recordId(4, action), action)).wait();
  const batchId = ethers.keccak256(ethers.toUtf8Bytes("batch:incident"));
  await (await registry.anchorAuditBatch(batchId, digest("root"), 3, now, now + 1)).wait();
  const revocation = digest("revoke-alice");
  await (await registry.anchorRevocationDetailed(recordId(3, revocation), hashes.alice, [recordId(1, credential)],
    revocation, new Date().toISOString(), "ROOT_AUTHORIZER", ["CREATE_ORDER"])).wait();
  assert.equal(await registry.agentRevoked(hashes.alice), true);

  await assert.rejects(registry.connect(alice).unpause(), /ROOT_ONLY/);
  const exit = await (await registry.unpause()).wait();
  assert.ok(exit.logs.map((log) => registry.interface.parseLog(log)).some((e) => e?.name === "IncidentModeExited"));
  assert.equal(await registry.paused(), false);
  assert.equal(await registry.pausedAt(), 0n);
  await (await registry.registerAgent(hashes.bob, await bob.getAddress())).wait();
});

test("GrantAuthority refuses new grants while its registry is in incident mode", async () => {
  const { root, registry, hashes, permission } = await fixture();
  const grantsArtifact = await load("GrantAuthority");
  const grants = await new ethers.ContractFactory(grantsArtifact.abi, grantsArtifact.bytecode, root)
    .deploy(await registry.getAddress());
  await grants.waitForDeployment();
  const expiry = Number((await provider.getBlock("latest")).timestamp) + 3600;
  await (await grants.issueGrant(digest("g1"), hashes.alice, permission, ethers.ZeroHash, expiry)).wait();
  await (await registry.pause("freeze grants")).wait();
  await assert.rejects(grants.issueGrant(digest("g2"), hashes.alice, permission, ethers.ZeroHash, expiry),
    /REGISTRY_PAUSED/);
  await (await grants.revokeGrant(digest("g1"))).wait();          // revocation still works
  assert.equal(await grants.isValidNow(digest("g1")), false);
  await (await registry.unpause()).wait();
  // A distinct id: ethers caches identical in-flight requests for 250 ms, so
  // repeating the exact rejected call would replay the cached rejection.
  await (await grants.issueGrant(digest("g3"), hashes.alice, permission, ethers.ZeroHash, expiry)).wait();
  assert.equal(await grants.isValidNow(digest("g3")), true);
});
