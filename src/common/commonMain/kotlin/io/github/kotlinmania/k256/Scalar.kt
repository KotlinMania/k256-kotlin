// port-lint: source arithmetic/scalar.rs
package io.github.kotlinmania.k256

import io.github.kotlinmania.constanttimeeq.constantTimeEq
import io.github.kotlinmania.getrandom.GetrandomResult
import io.github.kotlinmania.getrandom.getrandom
import io.github.kotlinmania.numbigint.BigUint
import io.github.kotlinmania.numbigint.div
import io.github.kotlinmania.numbigint.minus
import io.github.kotlinmania.numbigint.plus
import io.github.kotlinmania.numbigint.rem
import io.github.kotlinmania.numbigint.times
import io.github.kotlinmania.primeorder.PrimeScalar
import io.github.kotlinmania.zeroize.Zeroize
import io.github.kotlinmania.zeroize.zeroize

/**
 * Scalar element modulo secp256k1 group order `n`.
 */
class Scalar internal constructor(
    internal var value: BigUint,
) : PrimeScalar<Scalar>,
    Comparable<Scalar>,
    Zeroize {
    private var cachedBytes: ByteArray? = null

    constructor() : this(BigUint.zero())

    private fun bytesView(): ByteArray {
        val existing = cachedBytes
        if (existing != null) return existing
        val be = value.toBytesBe()
        val out = ByteArray(32)
        val offset = 32 - be.size
        for (i in be.indices) {
            out[offset + i] = be[i].toByte()
        }
        cachedBytes = out
        return out
    }

    override fun toBytes(): ByteArray = bytesView().copyOf()

    override fun add(other: Scalar): Scalar {
        val sum = value + other.value
        return Scalar(if (sum >= ORDER_BIGUINT) sum - ORDER_BIGUINT else sum)
    }

    fun double(): Scalar = add(this)

    override fun sub(other: Scalar): Scalar {
        val diff =
            if (value >= other.value) {
                value - other.value
            } else {
                ORDER_BIGUINT - (other.value - value)
            }
        return Scalar(diff)
    }

    fun multiply(rhs: Scalar): Scalar = Scalar((value * rhs.value) % ORDER_BIGUINT)

    override fun mul(other: Scalar): Scalar = multiply(other)

    fun square(): Scalar = multiply(this)

    override fun negate(): Scalar = if (value.isZero()) ZERO else Scalar(ORDER_BIGUINT - value)

    override fun invert(): Scalar? =
        if (isZero()) null else Scalar(value.modpow(ORDER_MINUS_TWO, ORDER_BIGUINT))

    override fun isZero(): Boolean = value.isZero()

    fun isOdd(): Boolean = (bytesView()[31].toInt() and 1) != 0

    override fun isHigh(): Boolean = value > FRAC_ORDER_TWO

    override fun bit(index: Int): Int {
        if (index < 0 || index >= 256) return 0
        val byteIndex = 31 - (index / 8)
        return (bytesView()[byteIndex].toInt() ushr (index % 8)) and 1
    }

    fun ctEq(other: Scalar): Boolean = constantTimeEq(bytesView(), other.bytesView())

    override fun zeroize() {
        cachedBytes?.zeroize()
        cachedBytes = null
        value = BigUint.zero()
    }

    override fun compareTo(other: Scalar): Int = value.compareTo(other.value)

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is Scalar) return false
        return ctEq(other)
    }

    override fun hashCode(): Int = bytesView().contentHashCode()

    override fun toString(): String = "Scalar(0x${bytesView().toHexString()})"

    companion object {
        internal const val ORDER_HEX: String =
            "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141"

        private val ORDER_BYTES: ByteArray = ORDER_HEX.hexToByteArray()

        internal val ORDER_BIGUINT: BigUint =
            BigUint.fromBytesBe(List(32) { i -> ORDER_BYTES[i].toUByte() })

        private val ORDER_MINUS_ONE: BigUint = ORDER_BIGUINT - BigUint.one()
        private val ORDER_MINUS_TWO: BigUint = ORDER_BIGUINT - BigUint.fromU64(2uL)!!
        private val FRAC_ORDER_TWO: BigUint = ORDER_MINUS_ONE / BigUint.fromU64(2uL)!!

        val ZERO: Scalar = Scalar(BigUint.zero())
        val ONE: Scalar = Scalar(BigUint.one())

        fun fromU64(v: ULong): Scalar {
            val raw = BigUint.fromU64(v)!!
            return Scalar(if (raw >= ORDER_BIGUINT) raw % ORDER_BIGUINT else raw)
        }

        fun fromU32(v: UInt): Scalar = fromU64(v.toULong())

        fun fromBytes(bytes: ByteArray): Scalar? {
            if (bytes.size != 32) return null
            val candidate = BigUint.fromBytesBe(List(32) { i -> bytes[i].toUByte() })
            if (candidate >= ORDER_BIGUINT) return null
            return Scalar(candidate)
        }

        fun fromRepr(bytes: ByteArray): Scalar? = fromBytes(bytes)

        fun fromHex(hex: String): Scalar? {
            val clean = if (hex.startsWith("0x") || hex.startsWith("0X")) hex.substring(2) else hex
            return fromBytes(clean.padStart(64, '0').hexToByteArray())
        }

        fun reduceBytes(bytes: ByteArray): Scalar {
            val v = BigUint.fromBytesBe(List(bytes.size) { i -> bytes[i].toUByte() })
            return Scalar(v % ORDER_BIGUINT)
        }

        fun reduceNonZeroBytes(bytes: ByteArray): Scalar {
            val v = BigUint.fromBytesBe(List(bytes.size) { i -> bytes[i].toUByte() })
            return Scalar((v % ORDER_MINUS_ONE) + BigUint.one())
        }

        fun random(): Scalar {
            val bytes = ByteArray(32)
            while (true) {
                when (val res = getrandom(bytes)) {
                    is GetrandomResult.Ok -> Unit
                    is GetrandomResult.Failure -> throw IllegalStateException("getrandom failed: ${res.errorMessage}")
                }
                val scalar = fromBytes(bytes)
                if (scalar != null) {
                    bytes.zeroize()
                    return scalar
                }
            }
        }
    }
}
