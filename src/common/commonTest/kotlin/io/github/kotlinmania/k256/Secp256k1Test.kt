package io.github.kotlinmania.k256

import io.github.kotlinmania.ecdsa.EcdsaError
import io.github.kotlinmania.ecdsa.recovery.RecoveryId
import io.github.kotlinmania.k256.testvectors.ecdsa.ECDSA_TEST_VECTORS
import io.github.kotlinmania.k256.testvectors.group.ADD_TEST_VECTORS
import io.github.kotlinmania.k256.testvectors.group.MUL_TEST_VECTORS
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull

class Secp256k1Test {
    @Test
    fun curveMetadataAndFieldScalarArithmetic() {
        assertEquals(32, Secp256k1.FIELD_BYTES_SIZE)
        assertEquals("1.3.132.0.10", Secp256k1.OID)
        assertEquals("secp256k1", Secp256k1.CRV)

        val feTwo = FieldElement.TWO
        val feInv = feTwo.invert()!!
        assertEquals(FieldElement.ONE, feTwo * feInv)
        val four = feTwo + feTwo
        assertEquals(four, four.sqrt()!!.square())

        val sOne = Scalar.ONE
        val sTwo = sOne + sOne
        val sThree = sTwo + sOne
        assertEquals(sTwo * sThree, sThree + sThree)
        assertEquals(sTwo, -(-sTwo))
        assertEquals(Scalar.ONE, sThree * sThree.invert()!!)
    }

    @Test
    fun affineSec1AndValidation() {
        val gen = AffinePoint.GENERATOR
        val compressed = gen.toSec1Bytes(compress = true)
        val uncompressed = gen.toSec1Bytes(compress = false)
        assertEquals(33, compressed.size)
        assertEquals(65, uncompressed.size)
        assertEquals(gen, AffinePoint.fromSec1Bytes(compressed))
        assertEquals(gen, AffinePoint.fromSec1Bytes(uncompressed))
        assertEquals(gen, -(-gen))
        assertEquals(AffinePoint.IDENTITY, AffinePoint.fromSec1Bytes(byteArrayOf(0x00)))

        val bad = uncompressed.copyOf()
        bad[64] = (bad[64].toInt() xor 0x01).toByte()
        assertNull(AffinePoint.fromSec1Bytes(bad))
        assertNull(AffinePoint.fromCoordinates(FieldElement.ONE, FieldElement.ONE))
    }

    @Test
    fun groupAddVectors() {
        var acc = ProjectivePoint.IDENTITY
        for ((expectedX, expectedY) in ADD_TEST_VECTORS) {
            acc = acc + ProjectivePoint.GENERATOR
            val aff = acc.toAffine()
            assertEquals(expectedX.toList(), aff.x.toBytes().toList())
            assertEquals(expectedY.toList(), aff.y.toBytes().toList())
        }
    }

    @Test
    fun groupMulVectorsBatch1() {
        verifyMulVectors(0, 5)
    }

    @Test
    fun groupMulVectorsBatch2() {
        verifyMulVectors(5, 10)
    }

    @Test
    fun groupMulVectorsBatch3() {
        verifyMulVectors(10, 15)
    }

    @Test
    fun groupMulVectorsBatch4() {
        verifyMulVectors(15, 20)
    }

    @Test
    fun groupMulVectorsBatch5() {
        verifyMulVectors(20, MUL_TEST_VECTORS.size)
    }

    private fun verifyMulVectors(
        fromIndex: Int,
        toIndex: Int,
    ) {
        for ((kBytes, expectedX, expectedY) in MUL_TEST_VECTORS.subList(fromIndex, toIndex)) {
            val k = Scalar.fromBytes(kBytes)!!
            val pt = (ProjectivePoint.GENERATOR * k).toAffine()
            assertEquals(expectedX.toList(), pt.x.toBytes().toList())
            assertEquals(expectedY.toList(), pt.y.toBytes().toList())
        }
    }

    @Test
    fun ecdsaVectorsAndNormalization() {
        for (vec in ECDSA_TEST_VECTORS) {
            val signer = SigningKey.fromBytes(vec.d)!!
            val verifier = signer.verifyingKey()
            assertEquals(
                vec.qX.toList(),
                verifier.affinePoint.x
                    .toBytes()
                    .toList(),
            )
            assertEquals(
                vec.qY.toList(),
                verifier.affinePoint.y
                    .toBytes()
                    .toList(),
            )
            val sig = Signature(vec.r, vec.s)
            verifier.verifyPrehash(vec.m, sig)
            assertFailsWith<EcdsaError.InvalidSignature> {
                val badMsg = vec.m.copyOf()
                badMsg[0] = (badMsg[0].toInt() xor 0x01).toByte()
                verifier.verifyPrehash(badMsg, sig)
            }
        }

        val sigHi =
            Signature.fromBytes(
                (
                    "20c01a910ebb2610af2d763fa09b3b30923c8e408b11df2c61ad76d970a2f1bc" +
                        "ee2f11ef8cb00a49617d1357f4d55641090a48f201e9b959c48f6f6bec6f938f"
                ).hexToByteArray(),
            )
        val sigLo =
            Signature.fromBytes(
                (
                    "20c01a910ebb2610af2d763fa09b3b30923c8e408b11df2c61ad76d970a2f1bc" +
                        "11d0ee10734ff5b69e82eca80b2aa9bdb1a493f4ad5ee6e1fb42ef20e3c6adb2"
                ).hexToByteArray(),
            )
        assertEquals(sigLo, sigHi.normalizeS())
        assertNull(sigLo.normalizeS())

        val alreadyLow =
            Signature.fromBytes(
                ByteArray(64).also {
                    it[0] = 1
                    it[32] = 1
                },
            )
        assertNull(alreadyLow.normalizeS())
    }

    @Test
    fun recoveryVectors() {
        val msg = "example message".encodeToByteArray()

        val pk0 =
            VerifyingKey.fromSec1Bytes(
                "021a7a569e91dbf60581509c7fc946d1003b60c7dee85299538db6353538d59574".hexToByteArray(),
            )!!
        val sig0 =
            Signature.fromBytes(
                (
                    "ce53abb3721bafc561408ce8ff99c909f7f0b18a2f788649d6470162ab1aa032" +
                        "3971edc523a6d6453f3fb6128d318d9db1a5ff3386feb1047d9816e780039d52"
                ).hexToByteArray(),
            )
        assertEquals(pk0, VerifyingKey.recoverFromMsg(msg, sig0, RecoveryId(0u)))

        val pk1 =
            VerifyingKey.fromSec1Bytes(
                "036d6caac248af96f6afa7f904f550253a0f3ef3f5aa2fe6838a95b216691468e2".hexToByteArray(),
            )!!
        val sig1 =
            Signature.fromBytes(
                (
                    "46c05b6368a44b8810d79859441d819b8e7cdc8bfd371e35c53196f4bcacdb51" +
                        "35c7facce2a97b95eacba8a586d87b7958aaf8368ab29cee481f76e871dbd9cb"
                ).hexToByteArray(),
            )
        assertEquals(pk1, VerifyingKey.recoverFromMsg(msg, sig1, RecoveryId(1u)))

        val signer = SigningKey.random()
        val (recSig, recId) = signer.signRecoverable(msg)
        assertEquals(signer.verifyingKey(), VerifyingKey.recoverFromMsg(msg, recSig, recId))
    }

    @Test
    fun ecdhDerAndPemRoundtrip() {
        val alice = EphemeralSecret(Scalar.fromU64(98765uL))
        val bob = EphemeralSecret(Scalar.fromU64(43210uL))
        val aliceShared = alice.diffieHellman(bob.publicKey())
        val bobShared = bob.diffieHellman(alice.publicKey())
        assertEquals(aliceShared, bobShared)
        assertNotEquals(ByteArray(32).toList(), aliceShared.rawSecretBytes().toList())

        val signer = SigningKey.random()
        val msg = "k256-kotlin message".encodeToByteArray()
        val sig = signer.sign(msg)
        val der = sig.toDer()
        assertEquals(sig, Signature.fromDer(der))
        signer.verifyingKey().verify(msg, Signature.fromDer(der))

        val sec1Der = signer.toSec1Der()
        val pkcs8Der = signer.toPkcs8Der()
        val pkcs8Pem = signer.toPkcs8Pem()
        assertEquals(signer.toBytes().toList(), SigningKey.fromSec1Der(sec1Der)?.toBytes()?.toList())
        assertEquals(signer.toBytes().toList(), SigningKey.fromPkcs8Der(pkcs8Der)?.toBytes()?.toList())
        assertEquals(signer.toBytes().toList(), SigningKey.fromPkcs8Pem(pkcs8Pem)?.toBytes()?.toList())

        val verifier = signer.verifyingKey()
        val spkiDer = verifier.toSubjectPublicKeyInfoDer()
        val spkiPem = verifier.toSubjectPublicKeyInfoPem()
        assertEquals(verifier, VerifyingKey.fromSubjectPublicKeyInfoDer(spkiDer))
        assertEquals(verifier, VerifyingKey.fromSubjectPublicKeyInfoPem(spkiPem))

        assertNotNull(SecretKey.fromBytes(signer.toBytes()))
        signer.close()
        assertEquals(ByteArray(32).toList(), signer.toBytes().toList())
        alice.close()
        aliceShared.close()
        assertFalse(verifier.affinePoint.isIdentity())
    }
}
