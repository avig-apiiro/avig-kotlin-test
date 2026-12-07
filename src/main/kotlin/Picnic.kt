package crypto.picnic

import java.math.BigInteger
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.SecureRandom
import java.security.Security
import java.security.Signature
import java.security.spec.X509EncodedKeySpec
import java.util.Date
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import org.bouncycastle.pqc.legacy.picnic.PicnicKeyGenerationParameters
import org.bouncycastle.pqc.legacy.picnic.PicnicKeyPairGenerator
import org.bouncycastle.pqc.legacy.picnic.PicnicParameters
import org.bouncycastle.pqc.legacy.picnic.PicnicPrivateKeyParameters
import org.bouncycastle.pqc.legacy.picnic.PicnicPublicKeyParameters
import org.bouncycastle.pqc.legacy.picnic.PicnicSigner
import org.bouncycastle.pqc.jcajce.provider.BouncyCastlePQCProvider
import org.bouncycastle.pqc.jcajce.spec.PicnicParameterSpec

private val message = "sample message".toByteArray()

fun picnicWithJcaBouncyCastlePqcProvider(): ByteArray {
    Security.addProvider(BouncyCastlePQCProvider())
    val keyPairGenerator = KeyPairGenerator.getInstance("Picnic", "BCPQC")
    keyPairGenerator.initialize(PicnicParameterSpec.picnicl1fs, SecureRandom())
    val keyPair = keyPairGenerator.generateKeyPair()
    val signer = Signature.getInstance("Picnic", "BCPQC")
    signer.initSign(keyPair.private)
    signer.update(message)
    return signer.sign()
}

fun picnicWithJcaDigestSignature(): Boolean {
    Security.addProvider(BouncyCastlePQCProvider())
    val keyPairGenerator = KeyPairGenerator.getInstance("PICNIC", "BCPQC")
    keyPairGenerator.initialize(PicnicParameterSpec.fromName("picnic3l1"))
    val keyPair = keyPairGenerator.generateKeyPair()
    val signer = Signature.getInstance("SHA3-512WITHPICNIC", "BCPQC")
    signer.initSign(keyPair.private)
    signer.update(message)
    val signature = signer.sign()

    val keyFactory = KeyFactory.getInstance("PICNIC", "BCPQC")
    val publicKey = keyFactory.generatePublic(X509EncodedKeySpec(keyPair.public.encoded))
    val verifier = Signature.getInstance("SHA3-512WITHPICNIC", "BCPQC")
    verifier.initVerify(publicKey)
    verifier.update(message)
    return verifier.verify(signature)
}

fun picnicWithJcaProviderInstance(): ByteArray {
    val provider = BouncyCastlePQCProvider()
    val keyPairGenerator = KeyPairGenerator.getInstance("Picnic", provider)
    keyPairGenerator.initialize(PicnicParameterSpec.picnicl5full)
    val keyPair = keyPairGenerator.generateKeyPair()
    val signer = Signature.getInstance("SHAKE256withPICNIC", provider)
    signer.initSign(keyPair.private)
    signer.update(message)
    return signer.sign()
}

fun picnicWithBouncyCastleLightweight(): Boolean {
    val keyPairGenerator = PicnicKeyPairGenerator()
    keyPairGenerator.init(PicnicKeyGenerationParameters(SecureRandom(), PicnicParameters.picnicl3ur))
    val keyPair = keyPairGenerator.generateKeyPair()

    val signer = PicnicSigner()
    signer.init(true, keyPair.private as PicnicPrivateKeyParameters)
    val signature = signer.generateSignature(message)

    val publicKey = PicnicPublicKeyParameters(PicnicParameters.picnicl3ur, (keyPair.public as PicnicPublicKeyParameters).encoded)
    val verifier = PicnicSigner()
    verifier.init(false, publicKey)
    return verifier.verifySignature(message, signature)
}

fun picnicWithBouncyCastleCertificateSigner(): ByteArray {
    Security.addProvider(BouncyCastlePQCProvider())
    val keyPairGenerator = KeyPairGenerator.getInstance("Picnic", "BCPQC")
    keyPairGenerator.initialize(PicnicParameterSpec.picnic3l3)
    val keyPair = keyPairGenerator.generateKeyPair()
    val contentSigner = JcaContentSignerBuilder("SHA512WITHPICNIC").setProvider("BCPQC").build(keyPair.private)
    val name = X500Name("CN=Sample Picnic Certificate")
    val notBefore = Date()
    val notAfter = Date(notBefore.time + 365L * 24 * 60 * 60 * 1000)
    val certificate = JcaX509v3CertificateBuilder(name, BigInteger.ONE, notBefore, notAfter, name, keyPair.public)
        .build(contentSigner)
    return certificate.encoded
}
