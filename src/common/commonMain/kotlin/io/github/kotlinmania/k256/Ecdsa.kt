// port-lint: source ecdsa.rs
package io.github.kotlinmania.k256

import io.github.kotlinmania.constanttimeeq.constantTimeEq
import io.github.kotlinmania.ecdsa.recovery.RecoveryId
import io.github.kotlinmania.sha2.Sha256
import io.github.kotlinmania.zeroize.Zeroize
import io.github.kotlinmania.zeroize.ZeroizeOnDrop
import io.github.kotlinmania.ecdsa.Signature as CoreSignature
import io.github.kotlinmania.ecdsa.signing.SigningKey as CoreSigningKey
import io.github.kotlinmania.ecdsa.verifying.VerifyingKey as CoreVerifyingKey

/**
 * ECDSA/secp256k1 fixed-size signature `(r, s)` as 32-byte big-endian arrays.
 */
data class Signature(
    val r: ByteArray,
    val s: ByteArray,
) {
    init {
        require(r.size == 32) { "r must be 32 bytes" }
        require(s.size == 32) { "s must be 32 bytes" }
    }

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is Signature) return false
        return constantTimeEq(r, other.r) && constantTimeEq(s, other.s)
    }

    override fun hashCode(): Int {
        var result = r.contentHashCode()
        result = 31 * result + s.contentHashCode()
        return result
    }

    fun toBytes(): ByteArray = r + s

    fun toDer(): ByteArray = toCore().toDer()

    fun normalizeS(): Signature? = toCore().normalizeS()?.let(::fromCore)

    internal fun toCore(): CoreSignature<FieldElement, Scalar> =
        CoreSignature.fromBytes(Secp256k1CurveParams, toBytes())

    companion object {
        fun fromBytes(bytes: ByteArray): Signature {
            require(bytes.size == 64) { "Signature must be 64 bytes" }
            return Signature(bytes.copyOfRange(0, 32), bytes.copyOfRange(32, 64))
        }

        fun fromScalars(
            r: Scalar,
            s: Scalar,
        ): Signature = fromCore(CoreSignature.fromScalars(Secp256k1CurveParams, r, s))

        fun fromDer(derBytes: ByteArray): Signature = fromCore(CoreSignature.fromDer(Secp256k1CurveParams, derBytes))

        internal fun fromCore(sig: CoreSignature<FieldElement, Scalar>): Signature =
            Signature(sig.r.toBytes(), sig.s.toBytes())
    }
}

/**
 * ECDSA/secp256k1 signing key.
 */
class SigningKey(
    val secretScalar: NonZeroScalar,
) : Zeroize,
    ZeroizeOnDrop,
    AutoCloseable {
    constructor(scalar: Scalar) : this(NonZeroScalar(scalar))

    private fun toCore(): CoreSigningKey<FieldElement, Scalar> =
        CoreSigningKey.fromScalar(Secp256k1CurveParams, secretScalar.scalar)

    fun verifyingKey(): VerifyingKey = VerifyingKey(AffinePoint.fromPrimeOrder(toCore().verifyingKey().asAffine()))

    fun sign(msg: ByteArray): Signature = Signature.fromCore(toCore().sign(msg))

    fun signPrehash(prehash: ByteArray): Signature = Signature.fromCore(toCore().signPrehash(prehash))

    fun signRecoverable(msg: ByteArray): Pair<Signature, RecoveryId> {
        val (sig, recId) = toCore().signRecoverable(msg)
        return Signature.fromCore(sig) to recId
    }

    fun signPrehashRecoverable(prehash: ByteArray): Pair<Signature, RecoveryId> {
        val (sig, recId) = toCore().signPrehashRecoverable(prehash)
        return Signature.fromCore(sig) to recId
    }

    fun toBytes(): ByteArray = secretScalar.scalar.toBytes()

    fun toPkcs8Der(): ByteArray =
        K256KeyEncoding.encodePkcs8Der(toBytes(), verifyingKey().toSec1Bytes(false))

    fun toPkcs8Pem(): String = SecretKey(NonZeroScalar(secretScalar.scalar)).toPkcs8Pem()

    fun toSec1Der(): ByteArray =
        K256KeyEncoding.encodeSec1Der(toBytes(), verifyingKey().toSec1Bytes(false))

    override fun zeroize() {
        secretScalar.zeroize()
    }

    override fun close() {
        zeroize()
    }

    companion object {
        fun random(): SigningKey = SigningKey(NonZeroScalar.random())

        fun fromBytes(bytes: ByteArray): SigningKey? {
            val s = Scalar.fromBytes(bytes) ?: return null
            if (s.isZero()) return null
            return SigningKey(NonZeroScalar(s))
        }

        fun fromPkcs8Der(derBytes: ByteArray): SigningKey? =
            K256KeyEncoding.decodePkcs8Der(derBytes)?.let(::fromBytes)

        fun fromPkcs8Pem(pemText: String): SigningKey? =
            SecretKey.fromPkcs8Pem(pemText)?.let { SigningKey(it.scalar) }

        fun fromSec1Der(derBytes: ByteArray): SigningKey? =
            K256KeyEncoding.decodeSec1Der(derBytes)?.let(::fromBytes)

        fun sha256Digest(message: ByteArray): ByteArray = Sha256.digest(message)
    }
}

/**
 * ECDSA/secp256k1 verifying key (public key).
 */
class VerifyingKey(
    val affinePoint: AffinePoint,
) {
    init {
        require(!affinePoint.isIdentity()) { "VerifyingKey cannot be the identity point" }
    }

    private fun toCore(): CoreVerifyingKey<FieldElement, Scalar> =
        CoreVerifyingKey.fromAffine(affinePoint.toPrimeOrder())

    fun toSec1Bytes(compress: Boolean = false): ByteArray = affinePoint.toSec1Bytes(compress)

    fun toSubjectPublicKeyInfoDer(): ByteArray =
        K256KeyEncoding.encodeSpkiDer(toSec1Bytes(false))

    fun toSubjectPublicKeyInfoPem(): String = PublicKey(affinePoint).toSubjectPublicKeyInfoPem()

    fun verify(
        msg: ByteArray,
        signature: Signature,
    ) {
        toCore().verify(msg, signature.toCore())
    }

    fun verifyPrehash(
        prehash: ByteArray,
        signature: Signature,
    ) {
        toCore().verifyPrehash(prehash, signature.toCore())
    }

    override fun equals(other: Any?): Boolean = other is VerifyingKey && affinePoint == other.affinePoint

    override fun hashCode(): Int = affinePoint.hashCode()

    companion object {
        fun fromSec1Bytes(bytes: ByteArray): VerifyingKey? {
            val pt = AffinePoint.fromSec1Bytes(bytes) ?: return null
            return if (pt.isIdentity()) null else VerifyingKey(pt)
        }

        fun fromSubjectPublicKeyInfoDer(derBytes: ByteArray): VerifyingKey? =
            K256KeyEncoding.decodeSpkiDer(derBytes)?.let(::fromSec1Bytes)

        fun fromSubjectPublicKeyInfoPem(pemText: String): VerifyingKey? =
            PublicKey.fromSubjectPublicKeyInfoPem(pemText)?.let { VerifyingKey(it.point) }

        fun recoverFromMsg(
            msg: ByteArray,
            signature: Signature,
            recoveryId: RecoveryId,
        ): VerifyingKey {
            val core = CoreVerifyingKey.recoverFromMsg(Secp256k1CurveParams, msg, signature.toCore(), recoveryId)
            return VerifyingKey(AffinePoint.fromPrimeOrder(core.asAffine()))
        }

        fun recoverFromPrehash(
            prehash: ByteArray,
            signature: Signature,
            recoveryId: RecoveryId,
        ): VerifyingKey {
            val core =
                CoreVerifyingKey.recoverFromPrehash(Secp256k1CurveParams, prehash, signature.toCore(), recoveryId)
            return VerifyingKey(AffinePoint.fromPrimeOrder(core.asAffine()))
        }
    }
}
