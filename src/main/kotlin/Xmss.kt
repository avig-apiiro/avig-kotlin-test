package crypto.xmss

import java.math.BigInteger
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.SecureRandom
import java.security.Security
import java.security.Signature
import java.security.spec.X509EncodedKeySpec
import java.util.Date
import org.bouncycastle.asn1.nist.NISTObjectIdentifiers
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.crypto.digests.SHA256Digest
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import org.bouncycastle.pqc.crypto.xmss.XMSS
import org.bouncycastle.pqc.crypto.xmss.XMSSKeyGenerationParameters
import org.bouncycastle.pqc.crypto.xmss.XMSSKeyPairGenerator
import org.bouncycastle.pqc.crypto.xmss.XMSSParameters
import org.bouncycastle.pqc.crypto.xmss.XMSSPrivateKeyParameters
import org.bouncycastle.pqc.crypto.xmss.XMSSPublicKeyParameters
import org.bouncycastle.pqc.crypto.xmss.XMSSSigner
import org.bouncycastle.pqc.jcajce.interfaces.XMSSPrivateKey
import org.bouncycastle.pqc.jcajce.provider.BouncyCastlePQCProvider
import org.bouncycastle.pqc.jcajce.spec.XMSSParameterSpec

private val message = "sample message".toByteArray()

fun xmssWithJcaBouncyCastlePqcProvider(): Boolean {
    Security.addProvider(BouncyCastlePQCProvider())
    val keyPairGenerator = KeyPairGenerator.getInstance("XMSS", "BCPQC")
    keyPairGenerator.initialize(XMSSParameterSpec(10, XMSSParameterSpec.SHA256), SecureRandom())
    val keyPair = keyPairGenerator.generateKeyPair()
    val signer = Signature.getInstance("XMSS", "BCPQC")
    signer.initSign(keyPair.private)
    signer.update(message)
    val signature = signer.sign()

    val keyFactory = KeyFactory.getInstance("XMSS", "BCPQC")
    val publicKey = keyFactory.generatePublic(X509EncodedKeySpec(keyPair.public.encoded))
    val verifier = Signature.getInstance("XMSS", "BCPQC")
    verifier.initVerify(publicKey)
    verifier.update(message)
    return verifier.verify(signature)
}

fun xmssWithJcaPrehashSignature(): ByteArray {
    Security.addProvider(BouncyCastlePQCProvider())
    val keyPairGenerator = KeyPairGenerator.getInstance("XMSS", "BCPQC")
    keyPairGenerator.initialize(XMSSParameterSpec.SHA2_10_256, SecureRandom())
    val keyPair = keyPairGenerator.generateKeyPair()
    val signer = Signature.getInstance("SHA256withXMSS", "BCPQC")
    signer.initSign(keyPair.private)
    signer.update(message)
    return signer.sign()
}

fun xmssWithJcaKeyShards(): Long {
    Security.addProvider(BouncyCastlePQCProvider())
    val keyPairGenerator = KeyPairGenerator.getInstance("XMSS", "BCPQC")
    keyPairGenerator.initialize(XMSSParameterSpec(10, XMSSParameterSpec.SHAKE256))
    val keyPair = keyPairGenerator.generateKeyPair()
    val privateKey = keyPair.private as XMSSPrivateKey
    val shard = privateKey.extractKeyShard(16)
    val signer = Signature.getInstance("XMSS-SHAKE256", "BCPQC")
    signer.initSign(shard)
    signer.update(message)
    signer.sign()
    return privateKey.usagesRemaining
}

fun xmssWithBouncyCastleLightweight(): Boolean {
    val keyPairGenerator = XMSSKeyPairGenerator()
    keyPairGenerator.init(XMSSKeyGenerationParameters(XMSSParameters(10, SHA256Digest()), SecureRandom()))
    val keyPair = keyPairGenerator.generateKeyPair()

    val signer = XMSSSigner()
    signer.init(true, keyPair.private)
    val signature = signer.generateSignature(message)
    val updatedPrivateKey = signer.updatedPrivateKey as XMSSPrivateKeyParameters
    println("XMSS signatures left: ${updatedPrivateKey.usagesRemaining}")

    val verifier = XMSSSigner()
    verifier.init(false, keyPair.public as XMSSPublicKeyParameters)
    return verifier.verifySignature(message, signature)
}

fun xmssWithBouncyCastleXmssEngine(): Boolean {
    val xmss = XMSS(XMSSParameters(10, NISTObjectIdentifiers.id_sha256), SecureRandom())
    xmss.generateKeys()
    val signature = xmss.sign(message)
    val publicKey = xmss.exportPublicKey().toByteArray()
    return xmss.verifySignature(message, signature, publicKey)
}

fun xmssWithBouncyCastleCertificateSigner(): ByteArray {
    Security.addProvider(BouncyCastlePQCProvider())
    val keyPairGenerator = KeyPairGenerator.getInstance("XMSS", "BCPQC")
    keyPairGenerator.initialize(XMSSParameterSpec.SHA2_10_256)
    val keyPair = keyPairGenerator.generateKeyPair()
    val contentSigner = JcaContentSignerBuilder("SHA256withXMSS").setProvider("BCPQC").build(keyPair.private)
    val name = X500Name("CN=Sample XMSS Certificate")
    val notBefore = Date()
    val notAfter = Date(notBefore.time + 365L * 24 * 60 * 60 * 1000)
    val certificate = JcaX509v3CertificateBuilder(name, BigInteger.ONE, notBefore, notAfter, name, keyPair.public)
        .build(contentSigner)
    return certificate.encoded
}
