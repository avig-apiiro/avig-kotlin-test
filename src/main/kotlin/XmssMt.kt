package crypto.xmssmt

import java.math.BigInteger
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.SecureRandom
import java.security.Security
import java.security.Signature
import java.security.spec.PKCS8EncodedKeySpec
import java.security.spec.X509EncodedKeySpec
import java.util.Date
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.crypto.digests.SHA256Digest
import org.bouncycastle.crypto.digests.SHAKEDigest
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import org.bouncycastle.pqc.crypto.xmss.XMSSMT
import org.bouncycastle.pqc.crypto.xmss.XMSSMTKeyGenerationParameters
import org.bouncycastle.pqc.crypto.xmss.XMSSMTKeyPairGenerator
import org.bouncycastle.pqc.crypto.xmss.XMSSMTParameters
import org.bouncycastle.pqc.crypto.xmss.XMSSMTPrivateKeyParameters
import org.bouncycastle.pqc.crypto.xmss.XMSSMTPublicKeyParameters
import org.bouncycastle.pqc.crypto.xmss.XMSSMTSigner
import org.bouncycastle.pqc.jcajce.interfaces.XMSSMTPrivateKey
import org.bouncycastle.pqc.jcajce.provider.BouncyCastlePQCProvider
import org.bouncycastle.pqc.jcajce.spec.XMSSMTParameterSpec

private val message = "sample message".toByteArray()

fun xmssmtWithJcaBouncyCastlePqcProvider(): Boolean {
    Security.addProvider(BouncyCastlePQCProvider())
    val keyPairGenerator = KeyPairGenerator.getInstance("XMSSMT", "BCPQC")
    keyPairGenerator.initialize(XMSSMTParameterSpec(20, 10, XMSSMTParameterSpec.SHA256), SecureRandom())
    val keyPair = keyPairGenerator.generateKeyPair()

    val signer = Signature.getInstance("XMSSMT-SHA256", "BCPQC")
    signer.initSign(keyPair.private)
    signer.update(message)
    val signature = signer.sign()

    val verifier = Signature.getInstance("XMSSMT-SHA256", "BCPQC")
    verifier.initVerify(keyPair.public)
    verifier.update(message)
    return verifier.verify(signature)
}

fun xmssmtWithJcaPredefinedParameterSet(): Long {
    Security.addProvider(BouncyCastlePQCProvider())
    val keyPairGenerator = KeyPairGenerator.getInstance("XMSSMT", "BCPQC")
    keyPairGenerator.initialize(XMSSMTParameterSpec.XMSSMT_SHA2_20d4_256)
    val keyPair = keyPairGenerator.generateKeyPair()

    val privateKey = keyPair.private as XMSSMTPrivateKey
    val shard = privateKey.extractKeyShard(16)
    val signer = Signature.getInstance("SHA256withXMSSMT", "BCPQC")
    signer.initSign(shard)
    signer.update(message)
    signer.sign()
    return privateKey.usagesRemaining
}

fun xmssmtWithJcaKeyFactory(): Boolean {
    Security.addProvider(BouncyCastlePQCProvider())
    val keyPairGenerator = KeyPairGenerator.getInstance("XMSSMT", "BCPQC")
    keyPairGenerator.initialize(XMSSMTParameterSpec(20, 10, XMSSMTParameterSpec.SHAKE256), SecureRandom())
    val keyPair = keyPairGenerator.generateKeyPair()

    val keyFactory = KeyFactory.getInstance("XMSSMT", "BCPQC")
    val privateKey = keyFactory.generatePrivate(PKCS8EncodedKeySpec(keyPair.private.encoded))
    val publicKey = keyFactory.generatePublic(X509EncodedKeySpec(keyPair.public.encoded))

    val signer = Signature.getInstance("XMSSMT", "BCPQC")
    signer.initSign(privateKey)
    signer.update(message)
    val signature = signer.sign()

    val verifier = Signature.getInstance("XMSSMT", "BCPQC")
    verifier.initVerify(publicKey)
    verifier.update(message)
    return verifier.verify(signature)
}

fun xmssmtWithBouncyCastleLightweight(): Boolean {
    val parameters = XMSSMTParameters(20, 10, SHA256Digest())
    val keyPairGenerator = XMSSMTKeyPairGenerator()
    keyPairGenerator.init(XMSSMTKeyGenerationParameters(parameters, SecureRandom()))
    val keyPair = keyPairGenerator.generateKeyPair()

    val signer = XMSSMTSigner()
    signer.init(true, keyPair.private as XMSSMTPrivateKeyParameters)
    val signature = signer.generateSignature(message)
    val nextPrivateKey = signer.updatedPrivateKey as XMSSMTPrivateKeyParameters
    check(nextPrivateKey.usagesRemaining > 0)

    val verifier = XMSSMTSigner()
    verifier.init(false, keyPair.public as XMSSMTPublicKeyParameters)
    return verifier.verifySignature(message, signature)
}

fun xmssmtWithBouncyCastleLowLevelEngine(): Boolean {
    val xmssMt = XMSSMT(XMSSMTParameters(20, 10, SHAKEDigest(128)), SecureRandom())
    xmssMt.generateKeys()
    val signature = xmssMt.sign(message)
    return xmssMt.verifySignature(message, signature, xmssMt.exportPublicKey())
}

fun xmssmtWithBouncyCastleCertificateSigner(): ByteArray {
    Security.addProvider(BouncyCastlePQCProvider())
    val keyPairGenerator = KeyPairGenerator.getInstance("XMSSMT", "BCPQC")
    keyPairGenerator.initialize(XMSSMTParameterSpec(20, 10, XMSSMTParameterSpec.SHA256), SecureRandom())
    val keyPair = keyPairGenerator.generateKeyPair()

    val contentSigner = JcaContentSignerBuilder("XMSSMT-SHA256").setProvider("BCPQC").build(keyPair.private)
    val name = X500Name("CN=Sample XMSSMT Certificate")
    val notBefore = Date()
    val notAfter = Date(notBefore.time + 365L * 24 * 60 * 60 * 1000)
    val certificate = JcaX509v3CertificateBuilder(name, BigInteger.ONE, notBefore, notAfter, name, keyPair.public)
        .build(contentSigner)
    return certificate.encoded
}
