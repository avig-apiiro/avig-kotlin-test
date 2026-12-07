package crypto.sphincsplus

import com.google.crypto.tink.KeyTemplates
import com.google.crypto.tink.KeysetHandle
import com.google.crypto.tink.PublicKeySign
import com.google.crypto.tink.PublicKeyVerify
import com.google.crypto.tink.RegistryConfiguration
import com.google.crypto.tink.signature.PredefinedSignatureParameters
import com.google.crypto.tink.signature.SlhDsaParameters
import com.google.crypto.tink.signature.SlhDsaPrivateKey
import com.google.crypto.tink.signature.SlhDsaSignKeyManager
import com.google.crypto.tink.signature.subtle.SlhDsaSigner
import com.google.crypto.tink.signature.subtle.SlhDsaVerifier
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
import org.bouncycastle.jcajce.spec.SLHDSAParameterSpec
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import org.bouncycastle.pqc.crypto.slhdsa.HashSLHDSASigner
import org.bouncycastle.pqc.crypto.slhdsa.SLHDSAKeyGenerationParameters
import org.bouncycastle.pqc.crypto.slhdsa.SLHDSAKeyPairGenerator
import org.bouncycastle.pqc.crypto.slhdsa.SLHDSAParameters
import org.bouncycastle.pqc.crypto.slhdsa.SLHDSAPrivateKeyParameters
import org.bouncycastle.pqc.crypto.slhdsa.SLHDSAPublicKeyParameters
import org.bouncycastle.pqc.crypto.slhdsa.SLHDSASigner
import org.bouncycastle.pqc.legacy.sphincsplus.SPHINCSPlusKeyGenerationParameters
import org.bouncycastle.pqc.legacy.sphincsplus.SPHINCSPlusKeyPairGenerator
import org.bouncycastle.pqc.legacy.sphincsplus.SPHINCSPlusParameters
import org.bouncycastle.pqc.legacy.sphincsplus.SPHINCSPlusPrivateKeyParameters
import org.bouncycastle.pqc.legacy.sphincsplus.SPHINCSPlusPublicKeyParameters
import org.bouncycastle.pqc.legacy.sphincsplus.SPHINCSPlusSigner
import org.bouncycastle.pqc.jcajce.provider.BouncyCastlePQCProvider
import org.bouncycastle.pqc.jcajce.spec.SPHINCSPlusParameterSpec
import org.conscrypt.Conscrypt

private val message = "sample message".toByteArray()

fun sphincsplusWithJcaBouncyCastlePqcProvider(): ByteArray {
    Security.addProvider(BouncyCastlePQCProvider())
    val keyPairGenerator = KeyPairGenerator.getInstance("SPHINCSPlus", "BCPQC")
    keyPairGenerator.initialize(SPHINCSPlusParameterSpec.sha2_128f, SecureRandom())
    val keyPair = keyPairGenerator.generateKeyPair()
    val signer = Signature.getInstance("SPHINCSPlus", "BCPQC")
    signer.initSign(keyPair.private)
    signer.update(message)
    return signer.sign()
}

fun slhdsaWithJcaBouncyCastleProvider(): Boolean {
    Security.addProvider(BouncyCastleProvider())
    val keyPairGenerator = KeyPairGenerator.getInstance("SLH-DSA", "BC")
    keyPairGenerator.initialize(SLHDSAParameterSpec.slh_dsa_sha2_128f, SecureRandom())
    val keyPair = keyPairGenerator.generateKeyPair()
    val signer = Signature.getInstance("SLH-DSA", "BC")
    signer.initSign(keyPair.private)
    signer.update(message)
    val signature = signer.sign()

    val keyFactory = KeyFactory.getInstance("SLH-DSA", "BC")
    val publicKey = keyFactory.generatePublic(X509EncodedKeySpec(keyPair.public.encoded))
    val verifier = Signature.getInstance("SLH-DSA", "BC")
    verifier.initVerify(publicKey)
    verifier.update(message)
    return verifier.verify(signature)
}

fun slhdsaWithJcaParameterSetAlgorithmName(): ByteArray {
    Security.addProvider(BouncyCastleProvider())
    val keyPairGenerator = KeyPairGenerator.getInstance("SLH-DSA-SHAKE-128F", "BC")
    val keyPair = keyPairGenerator.generateKeyPair()
    val signer = Signature.getInstance("SLH-DSA-SHAKE-128F", "BC")
    signer.initSign(keyPair.private)
    signer.update(message)
    return signer.sign()
}

fun slhdsaWithJcaNamedParameterSpec(): ByteArray {
    Security.addProvider(BouncyCastleProvider())
    val keyPairGenerator = KeyPairGenerator.getInstance("SLH-DSA", "BC")
    keyPairGenerator.initialize(NamedParameterSpec("SLH-DSA-SHA2-128S"))
    val keyPair = keyPairGenerator.generateKeyPair()
    val signer = Signature.getInstance("SLH-DSA", "BC")
    signer.initSign(keyPair.private)
    signer.update(message)
    return signer.sign()
}

fun hashSlhdsaWithJca(): ByteArray {
    Security.addProvider(BouncyCastleProvider())
    val keyPairGenerator = KeyPairGenerator.getInstance("HASH-SLH-DSA", "BC")
    keyPairGenerator.initialize(SLHDSAParameterSpec.slh_dsa_sha2_128s_with_sha256, SecureRandom())
    val keyPair = keyPairGenerator.generateKeyPair()
    val signer = Signature.getInstance("HASH-SLH-DSA", "BC")
    signer.initSign(keyPair.private)
    signer.update(message)
    return signer.sign()
}

fun slhdsaWithJcaConscryptProvider(): ByteArray {
    val provider = Conscrypt.newProvider()
    val keyPairGenerator = KeyPairGenerator.getInstance("SLH-DSA-SHA2-128S", provider)
    val keyPair = keyPairGenerator.generateKeyPair()
    val signer = Signature.getInstance("SLH-DSA-SHA2-128S", provider)
    signer.initSign(keyPair.private)
    signer.update(message)
    return signer.sign()
}

fun sphincsplusWithBouncyCastleLightweight(): Boolean {
    val keyPairGenerator = SPHINCSPlusKeyPairGenerator()
    keyPairGenerator.init(SPHINCSPlusKeyGenerationParameters(SecureRandom(), SPHINCSPlusParameters.sha2_128f))
    val keyPair = keyPairGenerator.generateKeyPair()

    val signer = SPHINCSPlusSigner()
    signer.init(true, keyPair.private as SPHINCSPlusPrivateKeyParameters)
    val signature = signer.generateSignature(message)

    val publicKey = SPHINCSPlusPublicKeyParameters(
        SPHINCSPlusParameters.sha2_128f,
        (keyPair.public as SPHINCSPlusPublicKeyParameters).encoded,
    )
    val verifier = SPHINCSPlusSigner()
    verifier.init(false, publicKey)
    return verifier.verifySignature(message, signature)
}

fun slhdsaWithBouncyCastleLightweight(): Boolean {
    val keyPairGenerator = SLHDSAKeyPairGenerator()
    keyPairGenerator.init(SLHDSAKeyGenerationParameters(SecureRandom(), SLHDSAParameters.sha2_128f))
    val keyPair = keyPairGenerator.generateKeyPair()

    val signer = SLHDSASigner()
    signer.init(true, keyPair.private as SLHDSAPrivateKeyParameters)
    val signature = signer.generateSignature(message)

    val publicKey = SLHDSAPublicKeyParameters(
        SLHDSAParameters.sha2_128f,
        (keyPair.public as SLHDSAPublicKeyParameters).encoded,
    )
    val verifier = SLHDSASigner()
    verifier.init(false, publicKey)
    return verifier.verifySignature(message, signature)
}

fun hashSlhdsaWithBouncyCastleLightweight(): Boolean {
    val keyPairGenerator = SLHDSAKeyPairGenerator()
    keyPairGenerator.init(SLHDSAKeyGenerationParameters(SecureRandom(), SLHDSAParameters.sha2_128f_with_sha256))
    val keyPair = keyPairGenerator.generateKeyPair()

    val signer = HashSLHDSASigner()
    signer.init(true, keyPair.private)
    signer.update(message, 0, message.size)
    val signature = signer.generateSignature()

    val verifier = HashSLHDSASigner()
    verifier.init(false, keyPair.public)
    verifier.update(message, 0, message.size)
    return verifier.verifySignature(signature)
}

fun slhdsaWithBouncyCastleCertificateSigner(): ByteArray {
    Security.addProvider(BouncyCastleProvider())
    val keyPairGenerator = KeyPairGenerator.getInstance("SLH-DSA-SHA2-128F", "BC")
    val keyPair = keyPairGenerator.generateKeyPair()
    val contentSigner = JcaContentSignerBuilder("SLH-DSA-SHA2-128F").setProvider("BC").build(keyPair.private)
    val name = X500Name("CN=Sample SLH-DSA Certificate")
    val notBefore = Date()
    val notAfter = Date(notBefore.time + 365L * 24 * 60 * 60 * 1000)
    val certificate = JcaX509v3CertificateBuilder(name, BigInteger.ONE, notBefore, notAfter, name, keyPair.public)
        .build(contentSigner)
    return certificate.encoded
}

fun slhdsaWithGoogleTinkParameters(): ByteArray {
    SlhDsaSignKeyManager.registerPair()
    val parameters = SlhDsaParameters.createSlhDsaWithSha2And128S(SlhDsaParameters.Variant.NO_PREFIX)
    val privateKeysetHandle = KeysetHandle.generateNew(parameters)
    val signer = privateKeysetHandle.getPrimitive(RegistryConfiguration.get(), PublicKeySign::class.java)
    val signature = signer.sign(message)

    val verifier = privateKeysetHandle.publicKeysetHandle
        .getPrimitive(RegistryConfiguration.get(), PublicKeyVerify::class.java)
    verifier.verify(signature, message)
    return signature
}

fun slhdsaWithGoogleTinkKeyTemplate(): ByteArray {
    SlhDsaSignKeyManager.registerPair()
    val privateKeysetHandle = KeysetHandle.generateNew(KeyTemplates.get("SLH_DSA_SHA2_128S"))
    val signer = privateKeysetHandle.getPrimitive(RegistryConfiguration.get(), PublicKeySign::class.java)
    return signer.sign(message)
}

fun slhdsaWithGoogleTinkSubtle(): ByteArray {
    SlhDsaSignKeyManager.registerPair()
    val privateKeysetHandle = KeysetHandle.generateNew(PredefinedSignatureParameters.SLH_DSA_SHA2_128S)
    val privateKey = privateKeysetHandle.primary.key as SlhDsaPrivateKey
    val signer = SlhDsaSigner.create(privateKey)
    val signature = signer.sign(message)
    SlhDsaVerifier.create(privateKey.publicKey).verify(signature, message)
    return signature
}
