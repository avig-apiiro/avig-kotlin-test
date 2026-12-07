package crypto.rsa

import android.content.Context
import android.security.KeyPairGeneratorSpec
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import com.azure.core.credential.TokenCredential
import com.azure.security.keyvault.keys.KeyClientBuilder
import com.azure.security.keyvault.keys.cryptography.CryptographyClientBuilder
import com.azure.security.keyvault.keys.cryptography.models.EncryptionAlgorithm
import com.azure.security.keyvault.keys.models.CreateRsaKeyOptions
import com.google.crypto.tink.aead.subtle.AesGcmFactory
import com.google.crypto.tink.hybrid.subtle.RsaKemHybridEncrypt
import com.nimbusds.jose.EncryptionMethod
import com.nimbusds.jose.JWEAlgorithm
import com.nimbusds.jose.JWEHeader
import com.nimbusds.jose.JWEObject
import com.nimbusds.jose.Payload
import com.nimbusds.jose.crypto.RSAEncrypter
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator
import dev.whyoleg.cryptography.BinarySize.Companion.bits
import dev.whyoleg.cryptography.CryptographyProvider
import dev.whyoleg.cryptography.DelicateCryptographyApi
import dev.whyoleg.cryptography.algorithms.RSA
import dev.whyoleg.cryptography.algorithms.SHA256
import io.jsonwebtoken.Jwts
import org.bouncycastle.crypto.digests.SHA256Digest
import org.bouncycastle.crypto.encodings.OAEPEncoding
import org.bouncycastle.crypto.encodings.PKCS1Encoding
import org.bouncycastle.crypto.engines.RSABlindedEngine
import org.bouncycastle.crypto.engines.RSAEngine
import org.bouncycastle.crypto.generators.KDF2BytesGenerator
import org.bouncycastle.crypto.generators.RSAKeyPairGenerator
import org.bouncycastle.crypto.kems.RSAKEMGenerator
import org.bouncycastle.crypto.params.ParametersWithRandom
import org.bouncycastle.crypto.params.RSAKeyGenerationParameters
import org.bouncycastle.crypto.params.RSAKeyParameters
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.jose4j.jwe.ContentEncryptionAlgorithmIdentifiers
import org.jose4j.jwe.JsonWebEncryption
import org.jose4j.jwe.KeyManagementAlgorithmIdentifiers
import org.jose4j.jwk.RsaJwkGenerator
import org.springframework.security.crypto.encrypt.RsaAlgorithm
import org.springframework.security.crypto.encrypt.RsaRawEncryptor
import org.springframework.security.crypto.encrypt.RsaSecretEncryptor
import org.springframework.security.crypto.keygen.KeyGenerators
import software.amazon.awssdk.core.SdkBytes
import software.amazon.awssdk.services.kms.KmsClient
import software.amazon.awssdk.services.kms.model.CreateKeyRequest
import software.amazon.awssdk.services.kms.model.EncryptRequest
import software.amazon.awssdk.services.kms.model.EncryptionAlgorithmSpec
import software.amazon.awssdk.services.kms.model.KeySpec
import software.amazon.awssdk.services.kms.model.KeyUsageType
import java.math.BigInteger
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.SecureRandom
import java.security.Security
import java.security.interfaces.RSAPublicKey
import java.security.spec.MGF1ParameterSpec
import java.security.spec.RSAKeyGenParameterSpec
import java.security.spec.X509EncodedKeySpec
import java.util.Date
import javax.crypto.Cipher
import javax.crypto.spec.OAEPParameterSpec
import javax.crypto.spec.PSource
import javax.crypto.spec.SecretKeySpec
import javax.security.auth.x500.X500Principal

private val plaintext = "sample plaintext".toByteArray()
private val contextInfo = "sample context".toByteArray()

private fun randomBytes(size: Int): ByteArray = ByteArray(size).also { SecureRandom().nextBytes(it) }

fun rsaOaepWithJca(): ByteArray {
    val keyPairGenerator = KeyPairGenerator.getInstance("RSA")
    keyPairGenerator.initialize(3072)
    val keyPair = keyPairGenerator.generateKeyPair()
    val cipher = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding")
    val oaepSpec = OAEPParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256, PSource.PSpecified.DEFAULT)
    cipher.init(Cipher.ENCRYPT_MODE, keyPair.public, oaepSpec)
    return cipher.doFinal(plaintext)
}

fun rsaPkcs1WithJcaKeyFactory(encodedPublicKey: ByteArray): ByteArray {
    val publicKey = KeyFactory.getInstance("RSA").generatePublic(X509EncodedKeySpec(encodedPublicKey))
    val cipher = Cipher.getInstance("RSA/ECB/PKCS1Padding")
    cipher.init(Cipher.ENCRYPT_MODE, publicKey)
    return cipher.doFinal(plaintext)
}

fun rsaKeyWrapWithJcaKeyGenParameterSpec(): ByteArray {
    val keyPairGenerator = KeyPairGenerator.getInstance("RSA")
    keyPairGenerator.initialize(RSAKeyGenParameterSpec(4096, RSAKeyGenParameterSpec.F4))
    val keyPair = keyPairGenerator.generateKeyPair()
    val dataKey = SecretKeySpec(randomBytes(32), "AES")
    val cipher = Cipher.getInstance("RSA")
    cipher.init(Cipher.WRAP_MODE, keyPair.public)
    return cipher.wrap(dataKey)
}

fun rsaWithBouncyCastleProvider(): ByteArray {
    Security.addProvider(BouncyCastleProvider())
    val keyPairGenerator = KeyPairGenerator.getInstance("RSA", "BC")
    keyPairGenerator.initialize(2048)
    val keyPair = keyPairGenerator.generateKeyPair()
    val cipher = Cipher.getInstance("RSA/NONE/OAEPWithSHA256AndMGF1Padding", "BC")
    cipher.init(Cipher.ENCRYPT_MODE, keyPair.public)
    return cipher.doFinal(plaintext)
}

fun rsaOaepWithBouncyCastleLightweight(): ByteArray {
    val keyPairGenerator = RSAKeyPairGenerator()
    keyPairGenerator.init(RSAKeyGenerationParameters(BigInteger.valueOf(65537), SecureRandom(), 3072, 112))
    val keyPair = keyPairGenerator.generateKeyPair()
    val cipher = OAEPEncoding(RSAEngine(), SHA256Digest())
    cipher.init(true, keyPair.public)
    return cipher.processBlock(plaintext, 0, plaintext.size)
}

fun rsaPkcs1WithBouncyCastleLightweight(modulus: BigInteger, publicExponent: BigInteger): ByteArray {
    val publicKey = RSAKeyParameters(false, modulus, publicExponent)
    val cipher = PKCS1Encoding(RSABlindedEngine())
    cipher.init(true, ParametersWithRandom(publicKey, SecureRandom()))
    return cipher.processBlock(plaintext, 0, plaintext.size)
}

fun rsaKemWithBouncyCastleLightweight(): Pair<ByteArray, ByteArray> {
    val keyPairGenerator = RSAKeyPairGenerator()
    keyPairGenerator.init(RSAKeyGenerationParameters(BigInteger.valueOf(65537), SecureRandom(), 2048, 112))
    val keyPair = keyPairGenerator.generateKeyPair()
    val kemGenerator = RSAKEMGenerator(32, KDF2BytesGenerator(SHA256Digest()), SecureRandom())
    val secretWithEncapsulation = kemGenerator.generateEncapsulated(keyPair.public)
    return secretWithEncapsulation.secret to secretWithEncapsulation.encapsulation
}

fun rsaWithAndroidKeystore(): ByteArray {
    val keyPairGenerator = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_RSA, "AndroidKeyStore")
    val spec = KeyGenParameterSpec.Builder("sample-rsa-key", KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
        .setKeySize(3072)
        .setDigests(KeyProperties.DIGEST_SHA256, KeyProperties.DIGEST_SHA1)
        .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_RSA_OAEP)
        .build()
    keyPairGenerator.initialize(spec)
    val keyPair = keyPairGenerator.generateKeyPair()
    val cipher = Cipher.getInstance("${KeyProperties.KEY_ALGORITHM_RSA}/${KeyProperties.BLOCK_MODE_ECB}/${KeyProperties.ENCRYPTION_PADDING_RSA_OAEP}")
    val oaepSpec = OAEPParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA1, PSource.PSpecified.DEFAULT)
    cipher.init(Cipher.ENCRYPT_MODE, keyPair.public, oaepSpec)
    return cipher.doFinal(plaintext)
}

@Suppress("DEPRECATION")
fun rsaWithAndroidKeystoreLegacySpec(context: Context): ByteArray {
    val spec = KeyPairGeneratorSpec.Builder(context)
        .setAlias("sample-legacy-rsa-key")
        .setSubject(X500Principal("CN=sample"))
        .setSerialNumber(BigInteger.ONE)
        .setStartDate(Date())
        .setEndDate(Date(System.currentTimeMillis() + 365L * 24 * 60 * 60 * 1000))
        .setKeyType(KeyProperties.KEY_ALGORITHM_RSA)
        .setKeySize(2048)
        .build()
    val keyPairGenerator = KeyPairGenerator.getInstance("RSA", "AndroidKeyStore")
    keyPairGenerator.initialize(spec)
    val keyPair = keyPairGenerator.generateKeyPair()
    val cipher = Cipher.getInstance("RSA/ECB/PKCS1Padding")
    cipher.init(Cipher.ENCRYPT_MODE, keyPair.public)
    return cipher.doFinal(plaintext)
}

fun rsaKemWithGoogleTink(): ByteArray {
    val keyPairGenerator = KeyPairGenerator.getInstance("RSA")
    keyPairGenerator.initialize(3072)
    val keyPair = keyPairGenerator.generateKeyPair()
    val hybridEncrypt = RsaKemHybridEncrypt(keyPair.public as RSAPublicKey, "HmacSha256", randomBytes(16), AesGcmFactory(16))
    return hybridEncrypt.encrypt(plaintext, contextInfo)
}

fun rsaWithNimbusJoseJwe(): String {
    val recipientKey = RSAKeyGenerator(2048).keyID("sample-rsa-key").generate()
    val header = JWEHeader(JWEAlgorithm.RSA_OAEP_256, EncryptionMethod.A256GCM)
    val jweObject = JWEObject(header, Payload("sample plaintext"))
    jweObject.encrypt(RSAEncrypter(recipientKey.toPublicJWK()))
    return jweObject.serialize()
}

fun rsaWithJjwtJwe(): String {
    val keyPair = Jwts.SIG.RS256.keyPair().build()
    return Jwts.builder()
        .subject("sample")
        .encryptWith(keyPair.public, Jwts.KEY.RSA_OAEP_256, Jwts.ENC.A256GCM)
        .compact()
}

fun rsaWithJose4jJwe(): String {
    val recipientKey = RsaJwkGenerator.generateJwk(2048)
    val jwe = JsonWebEncryption()
    jwe.setPlaintext("sample plaintext")
    jwe.algorithmHeaderValue = KeyManagementAlgorithmIdentifiers.RSA_OAEP_256
    jwe.encryptionMethodHeaderParameter = ContentEncryptionAlgorithmIdentifiers.AES_128_CBC_HMAC_SHA_256
    jwe.key = recipientKey.publicKey
    return jwe.compactSerialization
}

fun rsaWithSpringSecurityRsaSecretEncryptor(): String {
    val keyPairGenerator = KeyPairGenerator.getInstance("RSA")
    keyPairGenerator.initialize(2048)
    val encryptor = RsaSecretEncryptor(keyPairGenerator.generateKeyPair(), RsaAlgorithm.OAEP, KeyGenerators.string().generateKey(), true)
    return encryptor.encrypt("sample plaintext")
}

fun rsaWithSpringSecurityRsaRawEncryptor(): ByteArray {
    val encryptor = RsaRawEncryptor(RsaAlgorithm.DEFAULT)
    return encryptor.encrypt(plaintext)
}

fun rsaOaepWithCryptographyKotlin(): ByteArray {
    val rsaOaep = CryptographyProvider.Default.get(RSA.OAEP)
    val keyPair = rsaOaep.keyPairGenerator(keySize = 3072.bits, digest = SHA256).generateKeyBlocking()
    return keyPair.publicKey.encryptor().encryptBlocking(plaintext, contextInfo)
}

@OptIn(DelicateCryptographyApi::class)
fun rsaPkcs1WithCryptographyKotlin(): ByteArray {
    val rsaPkcs1 = CryptographyProvider.Default.get(RSA.PKCS1)
    val keyPair = rsaPkcs1.keyPairGenerator(keySize = 2048.bits).generateKeyBlocking()
    return keyPair.publicKey.encryptor().encryptBlocking(plaintext)
}

fun rsaWithAwsKms(): ByteArray {
    KmsClient.create().use { kms ->
        val createKeyRequest = CreateKeyRequest.builder()
            .keySpec(KeySpec.RSA_3072)
            .keyUsage(KeyUsageType.ENCRYPT_DECRYPT)
            .build()
        val keyId = kms.createKey(createKeyRequest).keyMetadata().keyId()
        val encryptRequest = EncryptRequest.builder()
            .keyId(keyId)
            .plaintext(SdkBytes.fromByteArray(plaintext))
            .encryptionAlgorithm(EncryptionAlgorithmSpec.RSAES_OAEP_SHA_256)
            .build()
        return kms.encrypt(encryptRequest).ciphertextBlob().asByteArray()
    }
}

fun rsaWithAzureKeyVault(vaultUrl: String, credential: TokenCredential): ByteArray {
    val keyClient = KeyClientBuilder().vaultUrl(vaultUrl).credential(credential).buildClient()
    val rsaKey = keyClient.createRsaKey(CreateRsaKeyOptions("sample-rsa-key").setKeySize(3072))
    val cryptographyClient = CryptographyClientBuilder().keyIdentifier(rsaKey.id).credential(credential).buildClient()
    return cryptographyClient.encrypt(EncryptionAlgorithm.RSA_OAEP_256, plaintext).cipherText
}
