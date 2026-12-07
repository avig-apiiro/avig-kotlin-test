package crypto.chacha20poly1305

import com.google.crypto.tink.Aead
import com.google.crypto.tink.HybridEncrypt
import com.google.crypto.tink.KeyTemplates
import com.google.crypto.tink.KeysetHandle
import com.google.crypto.tink.RegistryConfiguration
import com.google.crypto.tink.aead.AeadConfig
import com.google.crypto.tink.aead.ChaCha20Poly1305Parameters
import com.google.crypto.tink.aead.PredefinedAeadParameters
import com.google.crypto.tink.hybrid.HpkeParameters
import com.google.crypto.tink.hybrid.HybridConfig
import com.goterl.lazysodium.LazySodiumJava
import com.goterl.lazysodium.SodiumJava
import com.goterl.lazysodium.interfaces.AEAD
import com.ionspin.kotlin.crypto.LibsodiumInitializer
import com.ionspin.kotlin.crypto.aead.AuthenticatedEncryptionWithAssociatedData
import com.ionspin.kotlin.crypto.util.LibsodiumRandom
import dev.whyoleg.cryptography.CryptographyProvider
import dev.whyoleg.cryptography.algorithms.ChaCha20Poly1305
import org.bouncycastle.crypto.params.AEADParameters
import org.bouncycastle.crypto.params.KeyParameter
import org.bouncycastle.jce.provider.BouncyCastleProvider
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec
import com.google.crypto.tink.subtle.ChaCha20Poly1305 as TinkSubtleChaCha20Poly1305
import org.bouncycastle.crypto.modes.ChaCha20Poly1305 as BcChaCha20Poly1305

private val plaintext = "hello chacha20-poly1305".toByteArray()
private val associatedData = "header".toByteArray()

private fun randomBytes(size: Int): ByteArray = ByteArray(size).also { SecureRandom().nextBytes(it) }

fun chacha20poly1305WithJca(): ByteArray {
    val keyGenerator = KeyGenerator.getInstance("ChaCha20")
    keyGenerator.init(256)
    val key = keyGenerator.generateKey()
    val cipher = Cipher.getInstance("ChaCha20-Poly1305")
    cipher.init(Cipher.ENCRYPT_MODE, key, IvParameterSpec(randomBytes(12)))
    cipher.updateAAD(associatedData)
    return cipher.doFinal(plaintext)
}

fun chacha20poly1305WithAndroidJcaTransformation(): ByteArray {
    val key = SecretKeySpec(randomBytes(32), "ChaCha20")
    val cipher = Cipher.getInstance("ChaCha20/Poly1305/NoPadding")
    cipher.init(Cipher.ENCRYPT_MODE, key, IvParameterSpec(randomBytes(12)))
    cipher.updateAAD(associatedData)
    return cipher.doFinal(plaintext)
}

fun chacha20poly1305WithBouncyCastleProvider(): ByteArray {
    val provider = BouncyCastleProvider()
    val key = KeyGenerator.getInstance("ChaCha20-Poly1305", provider).generateKey()
    val cipher = Cipher.getInstance("ChaCha20-Poly1305", provider)
    cipher.init(Cipher.ENCRYPT_MODE, key, IvParameterSpec(randomBytes(12)))
    cipher.updateAAD(associatedData)
    return cipher.doFinal(plaintext)
}

fun chacha20poly1305WithBouncyCastleLightweight(): ByteArray {
    val cipher = BcChaCha20Poly1305()
    cipher.init(true, AEADParameters(KeyParameter(randomBytes(32)), 128, randomBytes(12), associatedData))
    val output = ByteArray(cipher.getOutputSize(plaintext.size))
    val length = cipher.processBytes(plaintext, 0, plaintext.size, output, 0)
    cipher.doFinal(output, length)
    return output
}

fun chacha20poly1305WithTinkPredefinedParameters(): ByteArray {
    AeadConfig.register()
    val handle = KeysetHandle.generateNew(PredefinedAeadParameters.CHACHA20_POLY1305)
    val aead = handle.getPrimitive(RegistryConfiguration.get(), Aead::class.java)
    return aead.encrypt(plaintext, associatedData)
}

fun chacha20poly1305WithTinkParameters(): ByteArray {
    AeadConfig.register()
    val parameters = ChaCha20Poly1305Parameters.create(ChaCha20Poly1305Parameters.Variant.NO_PREFIX)
    val handle = KeysetHandle.generateNew(parameters)
    val aead = handle.getPrimitive(RegistryConfiguration.get(), Aead::class.java)
    return aead.encrypt(plaintext, associatedData)
}

fun chacha20poly1305WithTinkKeyTemplate(): ByteArray {
    AeadConfig.register()
    val handle = KeysetHandle.generateNew(KeyTemplates.get("CHACHA20_POLY1305"))
    val aead = handle.getPrimitive(RegistryConfiguration.get(), Aead::class.java)
    return aead.encrypt(plaintext, associatedData)
}

fun chacha20poly1305WithTinkSubtle(): ByteArray {
    val aead = TinkSubtleChaCha20Poly1305(randomBytes(32))
    return aead.encrypt(plaintext, associatedData)
}

fun chacha20poly1305WithTinkHpke(): ByteArray {
    HybridConfig.register()
    val parameters = HpkeParameters.builder()
        .setKemId(HpkeParameters.KemId.DHKEM_X25519_HKDF_SHA256)
        .setKdfId(HpkeParameters.KdfId.HKDF_SHA256)
        .setAeadId(HpkeParameters.AeadId.CHACHA20_POLY1305)
        .setVariant(HpkeParameters.Variant.NO_PREFIX)
        .build()
    val privateHandle = KeysetHandle.generateNew(parameters)
    val hybridEncrypt = privateHandle.publicKeysetHandle.getPrimitive(RegistryConfiguration.get(), HybridEncrypt::class.java)
    return hybridEncrypt.encrypt(plaintext, associatedData)
}

fun chacha20poly1305WithCryptographyKotlin(): ByteArray {
    val algorithm = CryptographyProvider.Default.get(ChaCha20Poly1305)
    val key = algorithm.keyGenerator().generateKeyBlocking()
    return key.cipher().encryptBlocking(plaintext, associatedData)
}

@OptIn(ExperimentalUnsignedTypes::class)
fun chacha20poly1305WithIonspinLibsodium(onEncrypted: (UByteArray) -> Unit) {
    LibsodiumInitializer.initializeWithCallback {
        val key = AuthenticatedEncryptionWithAssociatedData.chaCha20Poly1305IetfKeygen()
        val nonce = LibsodiumRandom.buf(12)
        val ciphertext = AuthenticatedEncryptionWithAssociatedData.chaCha20Poly1305IetfEncrypt(
            plaintext.toUByteArray(),
            associatedData.toUByteArray(),
            nonce,
            key
        )
        onEncrypted(ciphertext)
    }
}

fun chacha20poly1305WithLazysodium(): String {
    val lazySodium = LazySodiumJava(SodiumJava())
    val key = lazySodium.keygen(AEAD.Method.CHACHA20_POLY1305_IETF)
    val nonce = lazySodium.nonce(AEAD.CHACHA20POLY1305_IETF_NPUBBYTES)
    return lazySodium.encrypt("hello chacha20-poly1305", "header", nonce, key, AEAD.Method.CHACHA20_POLY1305_IETF)
}

fun chacha20poly1305WithLazysodiumNative(): ByteArray {
    val lazySodium = LazySodiumJava(SodiumJava())
    val key = ByteArray(AEAD.CHACHA20POLY1305_IETF_KEYBYTES)
    lazySodium.cryptoAeadChaCha20Poly1305IetfKeygen(key)
    val nonce = lazySodium.nonce(AEAD.CHACHA20POLY1305_IETF_NPUBBYTES)
    val ciphertext = ByteArray(plaintext.size + AEAD.CHACHA20POLY1305_IETF_ABYTES)
    val ciphertextLength = LongArray(1)
    lazySodium.cryptoAeadChaCha20Poly1305IetfEncrypt(
        ciphertext,
        ciphertextLength,
        plaintext,
        plaintext.size.toLong(),
        associatedData,
        associatedData.size.toLong(),
        null,
        nonce,
        key
    )
    return ciphertext
}
