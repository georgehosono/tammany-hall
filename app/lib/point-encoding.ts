import { ed25519, ristretto255 } from "@noble/curves/ed25519";
import type { Hex } from "viem";
import type { NoirMessageLimbs } from "./noir-prove";

// `BallotPayoutHonk` stores each curve point as `noir-bignum`'s 3x120-bit
// limb pair (see `readBallotPayoutView`). That's how the Noir circuit needs
// it, but it's six long numbers per point -- unreadable, and it doesn't fit
// a screenshot. The wire form these points actually travel in is a single
// 32-byte canonical encoding, which is what we reconstruct and show instead:
//
//   message              ristretto255  (the ElGamal plaintext group element)
//   election public key   ristretto255  (`pk_b`, the Naor-Yung half checked)
//   DBB verifying key      ed25519       (RFC 8032, an EdDSA verifying key)
//
// `@noble/curves` does the re-encoding; we only rebuild the field elements
// from the limbs. Round-tripped against `curve25519-dalek` fixtures.

const LIMB_BITS = 120n;
const LIMB_MASK = (1n << LIMB_BITS) - 1n;

/** `[limb0, limb1, limb2]` (each `0x`-hex, little-endian order) -> the field
 * element `limb0 + limb1·2^120 + limb2·2^240`. */
function limbsToField(limbs: readonly string[]): bigint {
	return (
		(BigInt(limbs[0]) & LIMB_MASK) +
		((BigInt(limbs[1]) & LIMB_MASK) << LIMB_BITS) +
		((BigInt(limbs[2]) & LIMB_MASK) << (LIMB_BITS * 2n))
	);
}

function toHex(bytes: Uint8Array): Hex {
	let s = "0x";
	for (const b of bytes) s += b.toString(16).padStart(2, "0");
	return s as Hex;
}

export type PointCurve = "ed25519" | "ristretto255";

/** The 32-byte canonical encoding of a point stored as limbs, as a `0x` hex
 * string. Returns `null` if the limbs don't decode to a valid point (a
 * malformed or non-`BallotPayoutHonk` contract). */
export function encodePointLimbs(
	point: NoirMessageLimbs,
	curve: PointCurve,
): Hex | null {
	try {
		const affine = { x: limbsToField(point.x), y: limbsToField(point.y) };
		const bytes =
			curve === "ed25519"
				? ed25519.Point.fromAffine(affine).toBytes()
				: ristretto255.Point.fromAffine(affine).toBytes();
		return toHex(bytes);
	} catch {
		return null;
	}
}
