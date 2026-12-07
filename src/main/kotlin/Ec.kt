package crypto.ec

import com.google.crypto.tink.HybridEncrypt
import com.google.crypto.tink.KeyTemplates
import com.google.crypto.tink.KeysetHandle
import com.google.crypto.tink.RegistryConfiguration
import com.google.crypto.tink.aead.AesGcmParameters
import com.google.crypto.tink.hybrid.EciesParameters
import com.google.crypto.tink.hybrid.HybridConfig
import com.google.crypto.tink.hybrid.PredefinedHybridParameters
import com.nimbusds.jose.EncryptionMethod
import com.nimbusds.jose.JWEAlgorithm
import com.nimbusds.jose.JWEHeader
import com.nimbusds.jose.JWEObject
import com.nimbusds.jose.Payload
import com.nimbusds.jose.crypto.ECDHEncrypter
import com.nimbusds.jose.jwk.Curve
import com.nimbusds.jose.jwk.gen.ECKeyGenerator
import java.security.KeyPairGenerator
import java.security.SecureRandom
import java.security.Security
import java.security.spec.ECGenParameterSpec
import javax.crypto.Cipher
import org.bouncycastle.asn1.x9.ECNamedCurveTable
import org.bouncycastle.crypto.DefaultBufferedBlockCipher
import org.bouncycastle.crypto.KeyEncoder
import org.bouncycastle.crypto.agreement.ECDHBasicAgreement
import org.bouncycastle.crypto.digests.SHA256Digest
import org.bouncycastle.crypto.engines.AESEngine
import org.bouncycastle.crypto.engines.EthereumIESEngine
import org.bouncycastle.crypto.engines.IESEngine
import org.bouncycastle.crypto.generators.ECKeyPairGenerator
import org.bouncycastle.crypto.generators.EphemeralKeyPairGenerator
import org.bouncycastle.crypto.generators.KDF2BytesGenerator
import org.bouncycastle.crypto.kems.ECIESKEMGenerator
import org.bouncycastle.crypto.macs.HMac
import org.bouncycastle.crypto.modes.CBCBlockCipher
import org.bouncycastle.crypto.modes.SICBlockCipher
import org.bouncycastle.crypto.paddings.PaddedBufferedBlockCipher
import org.bouncycastle.crypto.params.ECDomainParameters
import org.bouncycastle.crypto.params.ECKeyGenerationParameters
import org.bouncycastle.crypto.params.ECPublicKeyParameters
import org.bouncycastle.crypto.params.IESWithCipherParameters
import org.bouncycastle.crypto.params.ParametersWithIV
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.bouncycastle.jce.spec.IESParameterSpec

private val plaintext = "sample plaintext".toByteArray()
private val contextInfo = "sample context".toByteArray()

fun ecWithJcaEcies(): ByteArray {
    Security.addProvider(BouncyCastleProvider())
    val keyPairGenerator = KeyPairGenerator.getInstance("EC", "BC")
    keyPairGenerator.initialize(256)
    val keyPair = keyPairGenerator.generateKeyPair()
    val cipher = Cipher.getInstance("ECIES", "BC")
    cipher.init(Cipher.ENCRYPT_MODE, keyPair.public)
    return cipher.doFinal(plaintext)
}

fun ecWithJcaEciesAesCbc(): ByteArray {
    Security.addProvider(BouncyCastleProvider())
    val keyPairGenerator = KeyPairGenerator.getInstance("EC", "BC")
    keyPairGenerator.initialize(ECGenParameterSpec("secp256r1"))
    val keyPair = keyPairGenerator.generateKeyPair()
    val nonce = ByteArray(16).also { SecureRandom().nextBytes(it) }
    val parameterSpec = IESParameterSpec(contextInfo, contextInfo, 256, 256, nonce)
    val cipher = Cipher.getInstance("ECIESwithAES-CBC", "BC")
    cipher.init(Cipher.ENCRYPT_MODE, keyPair.public, parameterSpec)
    return cipher.doFinal(plaintext)
}

private val uncompressedPointEncoder = KeyEncoder { key -> (key as ECPublicKeyParameters).q.getEncoded(false) }

fun ecWithBouncyCastleLightweightIesEngine(): ByteArray {
    val domain = ECDomainParameters(ECNamedCurveTable.getByName("secp256r1"))
    val keyPairGenerator = ECKeyPairGenerator()
    keyPairGenerator.init(ECKeyGenerationParameters(domain, SecureRandom()))
    val recipient = keyPairGenerator.generateKeyPair()
    val engine = IESEngine(
        ECDHBasicAgreement(),
        KDF2BytesGenerator(SHA256Digest()),
        HMac(SHA256Digest()),
        PaddedBufferedBlockCipher(CBCBlockCipher.newInstance(AESEngine.newInstance())),
    )
    val iv = ByteArray(16).also { SecureRandom().nextBytes(it) }
    val parameters = ParametersWithIV(IESWithCipherParameters(contextInfo, contextInfo, 256, 256), iv)
    engine.init(recipient.public, parameters, EphemeralKeyPairGenerator(keyPairGenerator, uncompressedPointEncoder))
    return engine.processBlock(plaintext, 0, plaintext.size)
}

fun ecWithBouncyCastleEthereumIesEngine(): ByteArray {
    val domain = ECDomainParameters(ECNamedCurveTable.getByName("secp256k1"))
    val keyPairGenerator = ECKeyPairGenerator()
    keyPairGenerator.init(ECKeyGenerationParameters(domain, SecureRandom()))
    val recipient = keyPairGenerator.generateKeyPair()
    val engine = EthereumIESEngine(
        ECDHBasicAgreement(),
        EthereumIESEngine.HandshakeKDFFunction(1, SHA256Digest()),
        HMac(SHA256Digest()),
        ByteArray(0),
        DefaultBufferedBlockCipher(SICBlockCipher.newInstance(AESEngine.newInstance())),
    )
    val iv = ByteArray(16).also { SecureRandom().nextBytes(it) }
    val parameters = ParametersWithIV(IESWithCipherParameters(ByteArray(0), ByteArray(0), 128, 128), iv)
    engine.init(recipient.public, parameters, EphemeralKeyPairGenerator(keyPairGenerator, uncompressedPointEncoder))
    return engine.processBlock(plaintext, 0, plaintext.size)
}

fun ecWithBouncyCastleEciesKem(): Pair<ByteArray, ByteArray> {
    val domain = ECDomainParameters(ECNamedCurveTable.getByName("secp384r1"))
    val keyPairGenerator = ECKeyPairGenerator()
    keyPairGenerator.init(ECKeyGenerationParameters(domain, SecureRandom()))
    val recipient = keyPairGenerator.generateKeyPair()
    val kemGenerator = ECIESKEMGenerator(32, KDF2BytesGenerator(SHA256Digest()), SecureRandom())
    val secretWithEncapsulation = kemGenerator.generateEncapsulated(recipient.public)
    return secretWithEncapsulation.secret to secretWithEncapsulation.encapsulation
}

fun ecWithGoogleTinkKeyTemplate(): ByteArray {
    HybridConfig.register()
    val privateHandle = KeysetHandle.generateNew(KeyTemplates.get("ECIES_P256_HKDF_HMAC_SHA256_AES128_GCM"))
    val hybridEncrypt = privateHandle.publicKeysetHandle.getPrimitive(RegistryConfiguration.get(), HybridEncrypt::class.java)
    return hybridEncrypt.encrypt(plaintext, contextInfo)
}

fun ecWithGoogleTinkPredefinedParameters(): ByteArray {
    HybridConfig.register()
    val privateHandle = KeysetHandle.generateNew(PredefinedHybridParameters.ECIES_P256_HKDF_HMAC_SHA256_AES128_GCM)
    val hybridEncrypt = privateHandle.publicKeysetHandle.getPrimitive(RegistryConfiguration.get(), HybridEncrypt::class.java)
    return hybridEncrypt.encrypt(plaintext, contextInfo)
}

fun ecWithGoogleTinkEciesParameters(): ByteArray {
    HybridConfig.register()
    val demParameters = AesGcmParameters.builder()
        .setIvSizeBytes(12)
        .setKeySizeBytes(32)
        .setTagSizeBytes(16)
        .setVariant(AesGcmParameters.Variant.NO_PREFIX)
        .build()
    val eciesParameters = EciesParameters.builder()
        .setCurveType(EciesParameters.CurveType.NIST_P384)
        .setHashType(EciesParameters.HashType.SHA384)
        .setNistCurvePointFormat(EciesParameters.PointFormat.UNCOMPRESSED)
        .setVariant(EciesParameters.Variant.TINK)
        .setDemParameters(demParameters)
        .build()
    val privateHandle = KeysetHandle.generateNew(eciesParameters)
    val hybridEncrypt = privateHandle.publicKeysetHandle.getPrimitive(RegistryConfiguration.get(), HybridEncrypt::class.java)
    return hybridEncrypt.encrypt(plaintext, contextInfo)
}

fun ecWithNimbusJoseJweEcdhEs(): String {
    val recipientKey = ECKeyGenerator(Curve.P_256).generate()
    val header = JWEHeader(JWEAlgorithm.ECDH_ES, EncryptionMethod.A256GCM)
    val jweObject = JWEObject(header, Payload("sample plaintext"))
    jweObject.encrypt(ECDHEncrypter(recipientKey.toECPublicKey()))
    return jweObject.serialize()
}
