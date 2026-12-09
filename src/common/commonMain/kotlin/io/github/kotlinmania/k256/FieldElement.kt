// port-lint: source arithmetic/field.rs
package io.github.kotlinmania.k256

import io.github.kotlinmania.constanttimeeq.constantTimeEq
import io.github.kotlinmania.numbigint.BigUint
import io.github.kotlinmania.numbigint.div
import io.github.kotlinmania.numbigint.minus
import io.github.kotlinmania.numbigint.plus
import io.github.kotlinmania.numbigint.rem
import io.github.kotlinmania.numbigint.times
import io.github.kotlinmania.primeorder.PrimeFieldElement
import io.github.kotlinmania.zeroize.Zeroize

/**
 * Element in the finite field modulo secp256k1 prime `p = 2^256 - 2^32 - 977`.
 */
class FieldElement internal constructor(
    internal var value: BigUint,
) : PrimeFieldElement<FieldElement>,
    Comparable<FieldElement>,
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

    override fun add(other: FieldElement): FieldElement {
        val sum = value + other.value
        return FieldElement(if (sum >= MODULUS_BIGUINT) sum - MODULUS_BIGUINT else sum)
    }

    override fun sub(other: FieldElement): FieldElement {
        val diff =
            if (value >= other.value) {
                value - other.value
            } else {
                MODULUS_BIGUINT - (other.value - value)
            }
        return FieldElement(diff)
    }

    fun multiply(rhs: FieldElement): FieldElement = FieldElement((value * rhs.value) % MODULUS_BIGUINT)

    override fun mul(other: FieldElement): FieldElement = multiply(other)

    override fun square(): FieldElement = FieldElement((value * value) % MODULUS_BIGUINT)

    override fun negate(): FieldElement =
        if (value.isZero()) ZERO else FieldElement(MODULUS_BIGUINT - value)

    override fun double(): FieldElement = add(this)

    override fun isZero(): Boolean = value.isZero()

    override fun isOdd(): Boolean = (bytesView()[31].toInt() and 1) != 0

    override fun selfElement(): FieldElement = this

    override fun invert(): FieldElement? =
        if (isZero()) null else FieldElement(value.modpow(MODULUS_MINUS_TWO, MODULUS_BIGUINT))

    override fun sqrt(): FieldElement? {
        val candidate = FieldElement(value.modpow(P_PLUS_ONE_DIV_FOUR, MODULUS_BIGUINT))
        return if (candidate.square() == this) candidate else null
    }

    fun ctEq(other: FieldElement): Boolean = constantTimeEq(bytesView(), other.bytesView())

    override fun zeroize() {
        cachedBytes?.fill(0)
        cachedBytes = null
        value = BigUint.zero()
    }

    override fun compareTo(other: FieldElement): Int = value.compareTo(other.value)

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is FieldElement) return false
        return ctEq(other)
    }

    override fun hashCode(): Int = bytesView().contentHashCode()

    override fun toString(): String = "FieldElement(0x${bytesView().toHexString()})"

    companion object {
        internal const val MODULUS_HEX: String =
            "fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f"

        private val MODULUS_BYTES: ByteArray = MODULUS_HEX.hexToByteArray()

        internal val MODULUS_BIGUINT: BigUint =
            BigUint.fromBytesBe(List(32) { i -> MODULUS_BYTES[i].toUByte() })

        private val MODULUS_MINUS_TWO: BigUint =
            MODULUS_BIGUINT - BigUint.fromU64(2uL)!!

        private val P_PLUS_ONE_DIV_FOUR: BigUint =
            (MODULUS_BIGUINT + BigUint.one()) / BigUint.fromU64(4uL)!!

        val ZERO: FieldElement = FieldElement(BigUint.zero())

        val ONE: FieldElement = FieldElement(BigUint.one())

        val TWO: FieldElement = fromU64(2uL)

        fun fromU64(v: ULong): FieldElement {
            val raw = BigUint.fromU64(v)!!
            return FieldElement(if (raw >= MODULUS_BIGUINT) raw % MODULUS_BIGUINT else raw)
        }

        fun fromRepr(bytes: ByteArray): FieldElement? {
            if (bytes.size != 32) return null
            val candidate = BigUint.fromBytesBe(List(32) { i -> bytes[i].toUByte() })
            if (candidate >= MODULUS_BIGUINT) return null
            return FieldElement(candidate)
        }

        fun fromBytes(bytes: ByteArray): FieldElement {
            require(bytes.size == 32) { "FieldElement must be 32 bytes, got ${bytes.size}" }
            return fromRepr(bytes)
                ?: throw IllegalArgumentException("FieldElement not in range [0, p)")
        }

        fun fromHex(hex: String): FieldElement {
            val clean = if (hex.startsWith("0x") || hex.startsWith("0X")) hex.substring(2) else hex
            return fromBytes(clean.padStart(64, '0').hexToByteArray())
        }
    }
}
