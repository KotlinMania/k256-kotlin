// port-lint: source arithmetic.rs
package io.github.kotlinmania.k256

import io.github.kotlinmania.ecdsa.EcdsaCurveParams
import io.github.kotlinmania.primeorder.EquationKind
import io.github.kotlinmania.sha2.Sha256
import io.github.kotlinmania.primeorder.affine.AffinePoint as PrimeAffinePoint
import io.github.kotlinmania.primeorder.projective.ProjectivePoint as PrimeProjectivePoint

/**
 * Curve parameters for secp256k1 (SEC 2).
 *
 * The equation is `y² = x³ + 7`.
 */
object CurveParams {
    val EQUATION_A: FieldElement = FieldElement.ZERO

    val EQUATION_B: FieldElement = FieldElement.fromU64(7uL)

    val EQUATION_B3: FieldElement = EQUATION_B.add(EQUATION_B).add(EQUATION_B)

    val GENERATOR_X: FieldElement =
        FieldElement.fromHex("79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798")

    val GENERATOR_Y: FieldElement =
        FieldElement.fromHex("483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8")
}

/**
 * `primeorder` + `ecdsa` curve parameter descriptor for secp256k1.
 */
object Secp256k1CurveParams : EcdsaCurveParams<FieldElement, Scalar> {
    override val fieldZero: FieldElement = FieldElement.ZERO
    override val fieldOne: FieldElement = FieldElement.ONE
    override val scalarZero: Scalar = Scalar.ZERO
    override val scalarOne: Scalar = Scalar.ONE
    override val equationA: FieldElement = CurveParams.EQUATION_A
    override val equationB: FieldElement = CurveParams.EQUATION_B
    override val equationB3: FieldElement = CurveParams.EQUATION_B3
    override val generatorX: FieldElement = CurveParams.GENERATOR_X
    override val generatorY: FieldElement = CurveParams.GENERATOR_Y
    override val fieldByteSize: Int = 32
    override val scalarByteSize: Int = 32
    override val orderBitLength: Int = 256
    override val orderBytes: ByteArray = Scalar.ORDER_HEX.hexToByteArray()
    override val equationKind: EquationKind = EquationKind.ZERO

    override val normalizeS: Boolean = true
    override val digestBlockSize: Int = 64
    override val digestOutputSize: Int = 32
    override val digestAlgName: String = "Sha256"

    override fun fieldFromBytes(bytes: ByteArray): FieldElement? = FieldElement.fromRepr(bytes)

    override fun fieldFromU64(value: ULong): FieldElement = FieldElement.fromU64(value)

    override fun scalarFromBytes(bytes: ByteArray): Scalar? = Scalar.fromBytes(bytes)

    override fun scalarFromBytesReduced(bytes: ByteArray): Scalar {
        val sliced = if (bytes.size > 32) bytes.copyOfRange(0, 32) else bytes
        return Scalar.reduceBytes(sliced)
    }

    override fun defaultDigest(data: ByteArray): ByteArray = Sha256.digest(data)
}

/**
 * Elliptic curve point in affine coordinates for secp256k1.
 */
data class AffinePoint(
    val x: FieldElement,
    val y: FieldElement,
) {
    fun isIdentity(): Boolean = x.isZero() && y.isZero()

    fun negate(): AffinePoint = if (isIdentity()) IDENTITY else AffinePoint(x, y.negate())

    operator fun unaryMinus(): AffinePoint = negate()

    fun toProjective(): ProjectivePoint = ProjectivePoint.fromAffine(this)

    fun toSec1Bytes(compress: Boolean = false): ByteArray = toPrimeOrder().toSec1Bytes(compress)

    fun toEncodedPoint(compress: Boolean = false): EncodedPoint = EncodedPoint(toSec1Bytes(compress))

    internal fun toPrimeOrder(): PrimeAffinePoint<FieldElement, Scalar> =
        if (isIdentity()) {
            PrimeAffinePoint.identity(Secp256k1CurveParams)
        } else {
            PrimeAffinePoint.fromCoordinates(Secp256k1CurveParams, x.toBytes(), y.toBytes())
                ?: throw IllegalStateException("AffinePoint coordinates are not on the secp256k1 curve")
        }

    companion object {
        val IDENTITY: AffinePoint = AffinePoint(FieldElement.ZERO, FieldElement.ZERO)

        val GENERATOR: AffinePoint = AffinePoint(CurveParams.GENERATOR_X, CurveParams.GENERATOR_Y)

        fun fromCoordinates(
            x: FieldElement,
            y: FieldElement,
        ): AffinePoint? =
            PrimeAffinePoint.fromCoordinates(Secp256k1CurveParams, x.toBytes(), y.toBytes())?.let(::fromPrimeOrder)

        fun decompress(
            xBytes: ByteArray,
            yIsOdd: Boolean,
        ): AffinePoint? = PrimeAffinePoint.decompress(Secp256k1CurveParams, xBytes, yIsOdd)?.let(::fromPrimeOrder)

        fun fromSec1Bytes(bytes: ByteArray): AffinePoint? =
            PrimeAffinePoint.fromSec1Bytes(Secp256k1CurveParams, bytes)?.let(::fromPrimeOrder)

        fun fromEncodedPoint(encoded: EncodedPoint): AffinePoint? = fromSec1Bytes(encoded.bytes)

        internal fun fromPrimeOrder(point: PrimeAffinePoint<FieldElement, Scalar>): AffinePoint =
            if (point.isIdentity()) IDENTITY else AffinePoint(point.x, point.y)
    }
}

/**
 * Elliptic curve point in projective coordinates for secp256k1.
 */
data class ProjectivePoint(
    val x: FieldElement,
    val y: FieldElement,
    val z: FieldElement,
) {
    fun isIdentity(): Boolean = z.isZero()

    fun toAffine(): AffinePoint = AffinePoint.fromPrimeOrder(toPrimeOrder().toAffine())

    fun add(other: ProjectivePoint): ProjectivePoint =
        fromPrimeOrder(toPrimeOrder().add(other.toPrimeOrder()))

    fun addAffine(other: AffinePoint): ProjectivePoint =
        fromPrimeOrder(toPrimeOrder().addMixed(other.toPrimeOrder()))

    fun sub(other: ProjectivePoint): ProjectivePoint =
        fromPrimeOrder(toPrimeOrder().sub(other.toPrimeOrder()))

    fun double(): ProjectivePoint = fromPrimeOrder(toPrimeOrder().double())

    fun negate(): ProjectivePoint = fromPrimeOrder(toPrimeOrder().negate())

    fun mul(scalar: Scalar): ProjectivePoint = fromPrimeOrder(toPrimeOrder().mul(scalar))

    operator fun plus(other: ProjectivePoint): ProjectivePoint = add(other)

    operator fun minus(other: ProjectivePoint): ProjectivePoint = sub(other)

    operator fun unaryMinus(): ProjectivePoint = negate()

    operator fun times(scalar: Scalar): ProjectivePoint = mul(scalar)

    fun toSec1Bytes(compress: Boolean = false): ByteArray = toAffine().toSec1Bytes(compress)

    internal fun toPrimeOrder(): PrimeProjectivePoint<FieldElement, Scalar> =
        PrimeProjectivePoint(Secp256k1CurveParams, x, y, z)

    companion object {
        val IDENTITY: ProjectivePoint =
            ProjectivePoint(FieldElement.ZERO, FieldElement.ONE, FieldElement.ZERO)

        val GENERATOR: ProjectivePoint =
            ProjectivePoint(CurveParams.GENERATOR_X, CurveParams.GENERATOR_Y, FieldElement.ONE)

        fun fromAffine(point: AffinePoint): ProjectivePoint =
            if (point.isIdentity()) IDENTITY else ProjectivePoint(point.x, point.y, FieldElement.ONE)

        fun fromSec1Bytes(bytes: ByteArray): ProjectivePoint? =
            AffinePoint.fromSec1Bytes(bytes)?.toProjective()

        fun lincomb(
            points: List<ProjectivePoint>,
            scalars: List<Scalar>,
        ): ProjectivePoint {
            require(points.size == scalars.size) { "points and scalars must have the same length" }
            return fromPrimeOrder(
                PrimeProjectivePoint.lincomb(
                    Secp256k1CurveParams,
                    points.indices.map { i -> points[i].toPrimeOrder() to scalars[i] },
                ),
            )
        }

        internal fun fromPrimeOrder(point: PrimeProjectivePoint<FieldElement, Scalar>): ProjectivePoint =
            ProjectivePoint(point.x, point.y, point.z)
    }
}
