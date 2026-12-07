package crypto.falcon

import java.math.BigInteger
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.SecureRandom
import java.security.Security
import java.security.Signature
import java.security.spec.NamedParameterSpec
import java.security.spec.X509EncodedKeySpec
import java.util.Date
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import org.bouncycastle.pqc.crypto.falcon.FalconKeyGenerationParameters
import org.bouncycastle.pqc.crypto.falcon.FalconKeyPairGenerator
import org.bouncycastle.pqc.crypto.falcon.FalconParameters
import org.bouncycastle.pqc.crypto.falcon.FalconPrivateKeyParameters
import org.bouncycastle.pqc.crypto.falcon.FalconPublicKeyParameters
import org.bouncycastle.pqc.crypto.falcon.FalconSigner
import org.bouncycastle.pqc.jcajce.provider.BouncyCastlePQCProvider
import org.bouncycastle.pqc.jcajce.spec.FalconParameterSpec

private val message = "sample message".toByteArray()

fun falconWithJcaBouncyCastlePqcProvider(): ByteArray {
    Security.addProvider(BouncyCastlePQCProvider())
    val keyPairGenerator = KeyPairGenerator.getInstance("Falcon", "BCPQC")
    keyPairGenerator.initialize(FalconParameterSpec.falcon_512, SecureRandom())
    val keyPair = keyPairGenerator.generateKeyPair()
    val signer = Signature.getInstance("Falcon", "BCPQC")
    signer.initSign(keyPair.private)
    signer.update(message)
    return signer.sign()
}

fun falconWithJcaBouncyCastleProvider(): ByteArray {
    Security.addProvider(BouncyCastleProvider())
    val keyPairGenerator = KeyPairGenerator.getInstance("FALCON-1024", "BC")
    val keyPair = keyPairGenerator.generateKeyPair()
    val signer = Signature.getInstance("FALCON-1024", "BC")
    signer.initSign(keyPair.private)
    signer.update(message)
    return signer.sign()
}

fun falconWithJcaNamedParameterSpec(): Boolean {
    Security.addProvider(BouncyCastleProvider())
    val keyPairGenerator = KeyPairGenerator.getInstance("FALCON", "BC")
    keyPairGenerator.initialize(NamedParameterSpec("FALCON-512"))
    val keyPair = keyPairGenerator.generateKeyPair()
    val signer = Signature.getInstance("FALCON", "BC")
    signer.initSign(keyPair.private)
    signer.update(message)
    val signature = signer.sign()

    val keyFactory = KeyFactory.getInstance("Falcon", "BC")
    val publicKey = keyFactory.generatePublic(X509EncodedKeySpec(keyPair.public.encoded))
    val verifier = Signature.getInstance("FALCON", "BC")
    verifier.initVerify(publicKey)
    verifier.update(message)
    return verifier.verify(signature)
}

fun falconWithBouncyCastleLightweight(): Boolean {
    val keyPairGenerator = FalconKeyPairGenerator()
    keyPairGenerator.init(FalconKeyGenerationParameters(SecureRandom(), FalconParameters.falcon_512))
    val keyPair = keyPairGenerator.generateKeyPair()

    val signer = FalconSigner()
    signer.init(true, keyPair.private as FalconPrivateKeyParameters)
    val signature = signer.generateSignature(message)

    val publicKey = FalconPublicKeyParameters(FalconParameters.falcon_512, (keyPair.public as FalconPublicKeyParameters).h)
    val verifier = FalconSigner()
    verifier.init(false, publicKey)
    return verifier.verifySignature(message, signature)
}

fun falconWithBouncyCastleCertificateSigner(): ByteArray {
    Security.addProvider(BouncyCastleProvider())
    val keyPairGenerator = KeyPairGenerator.getInstance("FALCON-512", "BC")
    val keyPair = keyPairGenerator.generateKeyPair()
    val contentSigner = JcaContentSignerBuilder("FALCON-512").setProvider("BC").build(keyPair.private)
    val name = X500Name("CN=Sample Falcon Certificate")
    val notBefore = Date()
    val notAfter = Date(notBefore.time + 365L * 24 * 60 * 60 * 1000)
    val certificate = JcaX509v3CertificateBuilder(name, BigInteger.ONE, notBefore, notAfter, name, keyPair.public)
        .build(contentSigner)
    return certificate.encoded
}
