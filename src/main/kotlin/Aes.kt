package crypto.aes

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import androidx.security.crypto.EncryptedFile
import androidx.security.crypto.EncryptedSharedPreferences
import androidx.security.crypto.MasterKey
import com.goterl.lazysodium.LazySodiumJava
import com.goterl.lazysodium.SodiumJava
import com.goterl.lazysodium.interfaces.AEAD
import com.google.crypto.tink.Aead
import com.google.crypto.tink.KeyTemplates
import com.google.crypto.tink.KeysetHandle
import com.google.crypto.tink.RegistryConfiguration
import com.google.crypto.tink.aead.AeadConfig
import com.google.crypto.tink.aead.AesGcmKeyManager
import com.google.crypto.tink.aead.AesGcmParameters
import com.google.crypto.tink.aead.PredefinedAeadParameters
import com.google.crypto.tink.subtle.AesGcmJce
import dev.whyoleg.cryptography.CryptographyProvider
import dev.whyoleg.cryptography.algorithms.AES
import io.ktor.server.sessions.SessionTransportTransformerEncrypt
import korlibs.crypto.CipherMode
import korlibs.crypto.CipherPadding
import korlibs.crypto.with
import org.bouncycastle.crypto.CipherKeyGenerator
import org.bouncycastle.crypto.KeyGenerationParameters
import org.bouncycastle.crypto.engines.AESEngine
import org.bouncycastle.crypto.engines.AESWrapPadEngine
import org.bouncycastle.crypto.modes.CBCBlockCipher
import org.bouncycastle.crypto.modes.GCMBlockCipher
import org.bouncycastle.crypto.paddings.PKCS7Padding
import org.bouncycastle.crypto.paddings.PaddedBufferedBlockCipher
import org.bouncycastle.crypto.params.AEADParameters
import org.bouncycastle.crypto.params.KeyParameter
import org.bouncycastle.crypto.params.ParametersWithIV
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.jasypt.encryption.pbe.StandardPBEStringEncryptor
import org.jasypt.iv.RandomIvGenerator
import org.springframework.security.crypto.encrypt.AesBytesEncryptor
import org.springframework.security.crypto.encrypt.Encryptors
import org.springframework.security.crypto.keygen.KeyGenerators
import java.io.File
import java.security.AlgorithmParameters
import java.security.SecureRandom
import java.security.Security
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.PBEKeySpec
import javax.crypto.spec.SecretKeySpec
import korlibs.crypto.AES as KorlibsAes

private val plaintext = "sample plaintext".toByteArray()

private fun randomBytes(size: Int): ByteArray = ByteArray(size).also { SecureRandom().nextBytes(it) }

fun aesGcmWithJca(): ByteArray {
    val keyGenerator = KeyGenerator.getInstance("AES")
    keyGenerator.init(256)
    val key = keyGenerator.generateKey()
    val cipher = Cipher.getInstance("AES/GCM/NoPadding")
    cipher.init(Cipher.ENCRYPT_MODE, key, GCMParameterSpec(128, randomBytes(12)))
    cipher.updateAAD("header".toByteArray())
    return cipher.doFinal(plaintext)
}

fun aesCbcWithJcaSecretKeySpec(): ByteArray {
    val key = SecretKeySpec(randomBytes(16), "AES")
    val parameters = AlgorithmParameters.getInstance("AES")
    parameters.init(IvParameterSpec(randomBytes(16)))
    val cipher = Cipher.getInstance("AES/CBC/PKCS5Padding")
    cipher.init(Cipher.ENCRYPT_MODE, key, parameters)
    return cipher.doFinal(plaintext)
}

fun aesWithJcaPasswordDerivedKey(password: CharArray): ByteArray {
    val keyFactory = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256")
    val derived = keyFactory.generateSecret(PBEKeySpec(password, randomBytes(16), 210_000, 256))
    val key = SecretKeySpec(derived.encoded, "AES")
    val cipher = Cipher.getInstance("AES/CTR/NoPadding")
    cipher.init(Cipher.ENCRYPT_MODE, key, IvParameterSpec(randomBytes(16)))
    return cipher.doFinal(plaintext)
}

fun aesKeyWrapWithJca(): ByteArray {
    val keyGenerator = KeyGenerator.getInstance("AES")
    keyGenerator.init(256)
    val keyEncryptionKey = keyGenerator.generateKey()
    val dataKey = keyGenerator.generateKey()
    val cipher = Cipher.getInstance("AESWrap")
    cipher.init(Cipher.WRAP_MODE, keyEncryptionKey)
    return cipher.wrap(dataKey)
}

fun aesWithBouncyCastleProvider(): ByteArray {
    Security.addProvider(BouncyCastleProvider())
    val keyGenerator = KeyGenerator.getInstance("AES", "BC")
    keyGenerator.init(192)
    val cipher = Cipher.getInstance("AES/GCM/NoPadding", "BC")
    cipher.init(Cipher.ENCRYPT_MODE, keyGenerator.generateKey(), GCMParameterSpec(128, randomBytes(12)))
    return cipher.doFinal(plaintext)
}

fun aesGcmWithBouncyCastleLightweight(): ByteArray {
    val keyGenerator = CipherKeyGenerator()
    keyGenerator.init(KeyGenerationParameters(SecureRandom(), 256))
    val cipher = GCMBlockCipher.newInstance(AESEngine.newInstance())
    cipher.init(true, AEADParameters(KeyParameter(keyGenerator.generateKey()), 128, randomBytes(12)))
    val output = ByteArray(cipher.getOutputSize(plaintext.size))
    val length = cipher.processBytes(plaintext, 0, plaintext.size, output, 0)
    cipher.doFinal(output, length)
    return output
}

fun aesCbcWithBouncyCastleLightweight(): ByteArray {
    val cipher = PaddedBufferedBlockCipher(CBCBlockCipher.newInstance(AESEngine.newInstance()), PKCS7Padding())
    cipher.init(true, ParametersWithIV(KeyParameter(randomBytes(32)), randomBytes(16)))
    val output = ByteArray(cipher.getOutputSize(plaintext.size))
    val length = cipher.processBytes(plaintext, 0, plaintext.size, output, 0)
    val finalLength = cipher.doFinal(output, length)
    return output.copyOf(length + finalLength)
}

fun aesKeyWrapWithBouncyCastleLightweight(): ByteArray {
    val wrapEngine = AESWrapPadEngine()
    wrapEngine.init(true, KeyParameter(randomBytes(32)))
    val dataKey = randomBytes(32)
    return wrapEngine.wrap(dataKey, 0, dataKey.size)
}

fun aesWithAndroidKeystore(): ByteArray {
    val keyGenerator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
    val spec = KeyGenParameterSpec.Builder("sample-key", KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
        .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
        .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
        .setKeySize(256)
        .build()
    keyGenerator.init(spec)
    val key = keyGenerator.generateKey()
    val cipher = Cipher.getInstance("${KeyProperties.KEY_ALGORITHM_AES}/${KeyProperties.BLOCK_MODE_GCM}/${KeyProperties.ENCRYPTION_PADDING_NONE}")
    cipher.init(Cipher.ENCRYPT_MODE, key)
    return cipher.doFinal(plaintext)
}

fun aesWithJetpackSecurity(context: Context, file: File) {
    val masterKey = MasterKey.Builder(context)
        .setKeyScheme(MasterKey.KeyScheme.AES256_GCM)
        .build()
    val preferences = EncryptedSharedPreferences.create(
        context,
        "sample-preferences",
        masterKey,
        EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,
        EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM,
    )
    preferences.edit().putString("token", "value").apply()
    val encryptedFile = EncryptedFile.Builder(context, file, masterKey, EncryptedFile.FileEncryptionScheme.AES256_GCM_HKDF_4KB).build()
    encryptedFile.openFileOutput().use { it.write(plaintext) }
}

fun aesWithTinkKeyTemplate(): ByteArray {
    AeadConfig.register()
    val keysetHandle = KeysetHandle.generateNew(KeyTemplates.get("AES256_GCM"))
    val aead = keysetHandle.getPrimitive(RegistryConfiguration.get(), Aead::class.java)
    return aead.encrypt(plaintext, "context".toByteArray())
}

fun aesWithTinkParameters(): ByteArray {
    AeadConfig.register()
    val parameters = AesGcmParameters.builder()
        .setKeySizeBytes(32)
        .setIvSizeBytes(12)
        .setTagSizeBytes(16)
        .setVariant(AesGcmParameters.Variant.TINK)
        .build()
    val predefinedHandle = KeysetHandle.generateNew(PredefinedAeadParameters.AES128_GCM)
    val templateHandle = KeysetHandle.generateNew(AesGcmKeyManager.aes256GcmTemplate())
    val keysetHandle = KeysetHandle.generateNew(parameters)
    check(predefinedHandle.size() == 1 && templateHandle.size() == 1)
    return keysetHandle.getPrimitive(RegistryConfiguration.get(), Aead::class.java).encrypt(plaintext, null)
}

fun aesWithTinkSubtle(): ByteArray {
    val aead = AesGcmJce(randomBytes(32))
    return aead.encrypt(plaintext, "context".toByteArray())
}

fun aesWithSpringSecurityEncryptors(password: String): ByteArray {
    val salt = KeyGenerators.string().generateKey()
    val stronger = Encryptors.stronger(password, salt)
    val standard = Encryptors.standard(password, salt)
    val explicit = AesBytesEncryptor(password, salt, KeyGenerators.secureRandom(12), AesBytesEncryptor.CipherAlgorithm.GCM)
    check(standard.encrypt(plaintext).isNotEmpty())
    check(explicit.encrypt(plaintext).isNotEmpty())
    return stronger.encrypt(plaintext)
}

fun aesWithKtorSessions(): String {
    val transformer = SessionTransportTransformerEncrypt(randomBytes(16), randomBytes(32))
    return transformer.transformWrite("session-id=42")
}

fun aesWithJasypt(password: String): String {
    val encryptor = StandardPBEStringEncryptor()
    encryptor.setPassword(password)
    encryptor.setAlgorithm("PBEWithHMACSHA512AndAES_256")
    encryptor.setIvGenerator(RandomIvGenerator())
    return encryptor.encrypt("sample plaintext")
}

fun aesWithCryptographyKotlin(): ByteArray {
    val aesGcm = CryptographyProvider.Default.get(AES.GCM)
    val key = aesGcm.keyGenerator(AES.Key.Size.B256).generateKeyBlocking()
    return key.cipher().encryptBlocking(plaintext)
}

fun aesWithKorlibsCrypto(): ByteArray {
    val key = randomBytes(32)
    val iv = randomBytes(16)
    val cbc = KorlibsAes.encryptAesCbc(plaintext, key, iv, CipherPadding.PKCS7Padding)
    val ctr = KorlibsAes(key).with(CipherMode.CTR, CipherPadding.NoPadding, iv).encrypt(plaintext, 0, plaintext.size)
    check(ctr.isNotEmpty())
    return cbc
}

fun aesWithLazysodium(): String {
    val lazySodium = LazySodiumJava(SodiumJava())
    val key = lazySodium.keygen(AEAD.Method.AES256GCM)
    val nonce = lazySodium.nonce(AEAD.AES256GCM_NPUBBYTES)
    return lazySodium.encrypt("sample plaintext", null, nonce, key, AEAD.Method.AES256GCM)
}
