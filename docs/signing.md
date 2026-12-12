# Signing safely

What a signer, a wallet or a relayer should know. The exact rules are in [Protocol](protocol.md).

## Set an expiry

A signature stays valid until the account's nonce moves. A transaction that failed, because of slippage say, does not move it: anyone who saw the transaction can send it again later. So can a relayer who withheld it until the price moved.

Give every transaction a `valid_until`, the last slot it may land in. It is an option of `execute`, and it is signed: nobody can extend it.

For another kind of deadline, put an instruction that checks it beside the `Advance`, such as [sbpf-asm-timeout](https://github.com/deanmlittle/sbpf-asm-timeout). The signature covers every instruction, so it can't be removed.

**The exception is one-time keys** (Winternitz, XMSS): an expired signature has still used up its key. Read [their](https://github.com/blueshift-gg/vector-winternitz#signing-safely) [Readmes](https://github.com/blueshift-gg/vector-xmss#signing-safely) first.

## Cancel a signature

Move the nonce. An `execute` with no instructions does only that, and every signature made at the old nonce is dead. Sign one in the same session as the transactions it guards, and you can cancel them later without the key.

It must be sent alone, as a transaction of only the `Verify` and the `Advance`.

## Sign a chain in advance

The message a key signs is the nonce once it lands, so the next transaction can be signed straight away: sign the first at the account's nonce, the second at the `nextNonce` that the first `execute` returned, and so on. They land only in that order.

This also protects a sequence from being split. With a counter for a nonce, replacing transaction 1 with an empty one leaves 2 and 3 valid against a state their signer never approved. Here, replacing any transaction kills every later one.

## Run transactions in parallel

One nonce means one transaction at a time. A vector can have any number of **nonce accounts**, each a chain of its own, under the same key:

- Create one with a System `CreateAccount` of 72 bytes owned by Vector, then `InitializeNonce`. Anyone can pay. It can be used from the next slot.
- Sign over it by naming it beside the signer: `nonce_account` / `nonceAccount`, its address and its nonce.
- Transactions over different nonce accounts land, fail and expire independently.
- Moving the vector's own nonce cancels them all at once.

Never do this with a one-time key: two transactions in flight are two signatures by one key.

## Several signers

One `Advance` takes any number of accounts, of any verifiers. All their keys sign the same message, and each approves the whole transaction, including what the other accounts do.

The message depends on every signer's nonce. If one moves before the transaction lands, everyone signs again. A one-time key should sign last, beside signers whose nonces will not move: `execute` asks keys that rotate after all the others.

## For relayers

You can't change a transaction you relay, and it can't make you trust its signer. Vector protects the signer from you, not you from the signer.

- Simulate it and read it: your fee payer may be named in its instructions.
- Ask for a last instruction that checks your account's balance and owner.
- In a V1 transaction the compute and data limits and the priority fee are yours to set. They are not instructions, so no Vector signer signed them.
