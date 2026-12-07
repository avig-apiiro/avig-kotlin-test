package crypto.lms

import java.math.BigInteger
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.SecureRandom
import java.security.Security
import java.security.Signature
import java.security.spec.X509EncodedKeySpec
import java.util.Date
import org.bouncycastle.asn1.DEROctetString
import org.bouncycastle.asn1.nist.NISTObjectIdentifiers
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x509.AlgorithmIdentifier
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo
import org.bouncycastle.cert.jcajce.JcaX509ExtensionUtils
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.cms.CMSProcessableByteArray
import org.bouncycastle.cms.CMSSignedDataGenerator
import org.bouncycastle.cms.jcajce.JcaSimpleSignerInfoGeneratorBuilder
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import org.bouncycastle.pqc.crypto.lms.HSSKeyGenerationParameters
import org.bouncycastle.pqc.crypto.lms.HSSKeyPairGenerator
import org.bouncycastle.pqc.crypto.lms.HSSPrivateKeyParameters
import org.bouncycastle.pqc.crypto.lms.HSSSigner
import org.bouncycastle.pqc.crypto.lms.LMOtsParameters
import org.bouncycastle.pqc.crypto.lms.LMSKeyGenerationParameters
import org.bouncycastle.pqc.crypto.lms.LMSKeyPairGenerator
import org.bouncycastle.pqc.crypto.lms.LMSParameters
import org.bouncycastle.pqc.crypto.lms.LMSPrivateKeyParameters
import org.bouncycastle.pqc.crypto.lms.LMSSigner
import org.bouncycastle.pqc.crypto.lms.LMSigParameters
import org.bouncycastle.pqc.jcajce.interfaces.LMSPrivateKey
import org.bouncycastle.pqc.jcajce.provider.BouncyCastlePQCProvider
import org.bouncycastle.pqc.jcajce.spec.LMSHSSKeyGenParameterSpec
import org.bouncycastle.pqc.jcajce.spec.LMSKeyGenParameterSpec

private val message = "sample message".toByteArray()

fun lmsWithJcaBouncyCastlePqcProvider(): Long {
    Security.addProvider(BouncyCastlePQCProvider())
    val keyPairGenerator = KeyPairGenerator.getInstance("LMS", "BCPQC")
    keyPairGenerator.initialize(
        LMSKeyGenParameterSpec(LMSigParameters.lms_sha256_n32_h5, LMOtsParameters.sha256_n32_w4),
        SecureRandom()
    )
    val keyPair = keyPairGenerator.generateKeyPair()
    val signer = Signature.getInstance("LMS", "BCPQC")
    signer.initSign(keyPair.private)
    signer.update(message)
    signer.sign()
    return (keyPair.private as LMSPrivateKey).usagesRemaining
}

fun lmsWithJcaBouncyCastleProvider(): Boolean {
    Security.addProvider(BouncyCastleProvider())
    val keyPairGenerator = KeyPairGenerator.getInstance("LMS", "BC")
    keyPairGenerator.initialize(LMSKeyGenParameterSpec.fromNames("lms-sha256-n32-h10", "sha256-n32-w2"), SecureRandom())
    val keyPair = keyPairGenerator.generateKeyPair()
    val signer = Signature.getInstance("LMS", "BC")
    signer.initSign(keyPair.private)
    signer.update(message)
    val signature = signer.sign()

    val keyFactory = KeyFactory.getInstance("LMS", "BC")
    val publicKey = keyFactory.generatePublic(X509EncodedKeySpec(keyPair.public.encoded))
    val verifier = Signature.getInstance("LMS", "BC")
    verifier.initVerify(publicKey)
    verifier.update(message)
    return verifier.verify(signature)
}

fun hssWithJcaBouncyCastleProvider(): ByteArray {
    Security.addProvider(BouncyCastleProvider())
    val keyPairGenerator = KeyPairGenerator.getInstance("LMS", "BC")
    keyPairGenerator.initialize(
        LMSHSSKeyGenParameterSpec(
            LMSKeyGenParameterSpec(LMSigParameters.lms_sha256_n32_h10, LMOtsParameters.sha256_n32_w4),
            LMSKeyGenParameterSpec(LMSigParameters.lms_sha256_n32_h5, LMOtsParameters.sha256_n32_w4)
        ),
        SecureRandom()
    )
    val keyPair = keyPairGenerator.generateKeyPair()
    val signer = Signature.getInstance("LMS", "BC")
    signer.initSign(keyPair.private)
    signer.update(message)
    return signer.sign()
}

fun lmsWithJdkHssLmsVerification(): Boolean {
    Security.addProvider(BouncyCastleProvider())
    val keyPairGenerator = KeyPairGenerator.getInstance("LMS", "BC")
    keyPairGenerator.initialize(
        LMSHSSKeyGenParameterSpec(
            LMSKeyGenParameterSpec(LMSigParameters.lms_sha256_n32_h5, LMOtsParameters.sha256_n32_w8)
        )
    )
    val keyPair = keyPairGenerator.generateKeyPair()
    val signer = Signature.getInstance("LMS", "BC")
    signer.initSign(keyPair.private)
    signer.update(message)
    val signature = signer.sign()

    val bouncyCastlePublicKeyInfo = SubjectPublicKeyInfo.getInstance(keyPair.public.encoded)
    val rfc8708PublicKeyInfo = SubjectPublicKeyInfo(
        bouncyCastlePublicKeyInfo.algorithm,
        DEROctetString(bouncyCastlePublicKeyInfo.publicKeyData.bytes)
    )
    val keyFactory = KeyFactory.getInstance("HSS/LMS")
    val publicKey = keyFactory.generatePublic(X509EncodedKeySpec(rfc8708PublicKeyInfo.encoded))
    val verifier = Signature.getInstance("HSS/LMS")
    verifier.initVerify(publicKey)
    verifier.update(message)
    return verifier.verify(signature)
}

fun lmsWithBouncyCastleLightweight(): Boolean {
    val keyPairGenerator = LMSKeyPairGenerator()
    keyPairGenerator.init(
        LMSKeyGenerationParameters(
            LMSParameters(LMSigParameters.lms_sha256_n32_h5, LMOtsParameters.sha256_n32_w4),
            SecureRandom()
        )
    )
    val keyPair = keyPairGenerator.generateKeyPair()
    val privateKey = keyPair.private as LMSPrivateKeyParameters

    val signer = LMSSigner()
    signer.init(true, privateKey)
    val signature = signer.generateSignature(message)

    val verifier = LMSSigner()
    verifier.init(false, privateKey.publicKey)
    return verifier.verifySignature(message, signature)
}

fun hssWithBouncyCastleLightweight(): Boolean {
    val keyPairGenerator = HSSKeyPairGenerator()
    keyPairGenerator.init(
        HSSKeyGenerationParameters(
            arrayOf(
                LMSParameters(LMSigParameters.lms_sha256_n32_h10, LMOtsParameters.sha256_n32_w4),
                LMSParameters(LMSigParameters.lms_sha256_n32_h5, LMOtsParameters.sha256_n32_w2)
            ),
            SecureRandom()
        )
    )
    val keyPair = keyPairGenerator.generateKeyPair()
    val privateKey = keyPair.private as HSSPrivateKeyParameters

    val signer = HSSSigner()
    signer.init(true, privateKey)
    val signature = signer.generateSignature(message)

    val verifier = HSSSigner()
    verifier.init(false, privateKey.publicKey)
    return verifier.verifySignature(message, signature)
}

fun lmsWithBouncyCastleCertificateSigner(): ByteArray {
    Security.addProvider(BouncyCastleProvider())
    val keyPairGenerator = KeyPairGenerator.getInstance("LMS", "BC")
    keyPairGenerator.initialize(LMSKeyGenParameterSpec(LMSigParameters.lms_sha256_n32_h5, LMOtsParameters.sha256_n32_w4))
    val keyPair = keyPairGenerator.generateKeyPair()
    val contentSigner = JcaContentSignerBuilder("LMS").setProvider("BC").build(keyPair.private)
    val name = X500Name("CN=Sample LMS Certificate")
    val notBefore = Date()
    val notAfter = Date(notBefore.time + 365L * 24 * 60 * 60 * 1000)
    val certificate = JcaX509v3CertificateBuilder(name, BigInteger.ONE, notBefore, notAfter, name, keyPair.public)
        .build(contentSigner)
    return certificate.encoded
}

fun lmsWithBouncyCastleCmsSignedData(): ByteArray {
    Security.addProvider(BouncyCastleProvider())
    val keyPairGenerator = KeyPairGenerator.getInstance("LMS", "BC")
    keyPairGenerator.initialize(LMSKeyGenParameterSpec(LMSigParameters.lms_sha256_n32_h5, LMOtsParameters.sha256_n32_w4))
    val keyPair = keyPairGenerator.generateKeyPair()
    val keyIdentifier = JcaX509ExtensionUtils().createSubjectKeyIdentifier(keyPair.public).keyIdentifier
    val generator = CMSSignedDataGenerator()
    generator.addSignerInfoGenerator(
        JcaSimpleSignerInfoGeneratorBuilder()
            .setProvider("BC")
            .setContentDigest(AlgorithmIdentifier(NISTObjectIdentifiers.id_sha256))
            .build("LMS", keyPair.private, keyIdentifier)
    )
    return generator.generate(CMSProcessableByteArray(message), true).encoded
}
