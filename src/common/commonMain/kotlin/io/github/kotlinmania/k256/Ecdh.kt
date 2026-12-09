// port-lint: source ecdh.rs
package io.github.kotlinmania.k256

import io.github.kotlinmania.constanttimeeq.constantTimeEq
import io.github.kotlinmania.zeroize.Zeroize
import io.github.kotlinmania.zeroize.ZeroizeOnDrop
import io.github.kotlinmania.zeroize.zeroize

/**
 * Ephemeral Diffie-Hellman secret for secp256k1.
 */
class EphemeralSecret(
    val secretScalar: NonZeroScalar,
) : Zeroize,
    ZeroizeOnDrop,
    AutoCloseable {
    constructor(scalar: Scalar) : this(NonZeroScalar(scalar))

    fun publicKey(): PublicKey = PublicKey((ProjectivePoint.GENERATOR * secretScalar.scalar).toAffine())

    fun diffieHellman(publicKey: PublicKey): SharedSecret =
        diffieHellman(secretScalar.scalar, publicKey.point)

    override fun zeroize() {
        secretScalar.zeroize()
    }

    override fun close() {
        zeroize()
    }

    companion object {
        fun random(): EphemeralSecret = EphemeralSecret(NonZeroScalar.random())
    }
}

/**
 * Low-level secp256k1 Elliptic Curve Diffie-Hellman key agreement.
 */
fun diffieHellman(
    secretKey: Scalar,
    publicKey: AffinePoint,
): SharedSecret {
    require(!secretKey.isZero()) { "ECDH secret scalar must not be zero" }
    require(!publicKey.isIdentity()) { "ECDH public key must not be the identity point" }
    val sharedPoint = (publicKey.toProjective() * secretKey).toAffine()
    check(!sharedPoint.isIdentity()) { "ECDH produced identity point" }
    return SharedSecret(sharedPoint.x.toBytes())
}

/**
 * Shared secret computed via ECDH (32 bytes).
 */
class SharedSecret(
    val rawBytes: ByteArray,
) : Zeroize,
    ZeroizeOnDrop,
    AutoCloseable {
    init {
        require(rawBytes.size == 32) { "Shared secret must be 32 bytes" }
    }

    fun rawSecretBytes(): ByteArray = rawBytes

    override fun zeroize() {
        rawBytes.zeroize()
    }

    override fun close() {
        zeroize()
    }

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is SharedSecret) return false
        return constantTimeEq(rawBytes, other.rawBytes)
    }

    override fun hashCode(): Int = rawBytes.contentHashCode()
}
