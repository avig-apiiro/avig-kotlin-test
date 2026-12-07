package crypto.chacha20

import com.goterl.lazysodium.LazySodiumJava
import com.goterl.lazysodium.SodiumJava
import com.goterl.lazysodium.interfaces.Stream.Method
import com.ionspin.kotlin.crypto.LibsodiumInitializer
import com.ionspin.kotlin.crypto.stream.Stream
import com.ionspin.kotlin.crypto.stream.crypto_stream_chacha20_ietf_NONCEBYTES
import com.ionspin.kotlin.crypto.util.LibsodiumRandom
import com.ionspin.kotlin.crypto.util.encodeToUByteArray
import java.security.SecureRandom
import java.security.Security
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.spec.ChaCha20ParameterSpec
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec
import org.bouncycastle.crypto.engines.ChaCha7539Engine
import org.bouncycastle.crypto.engines.ChaChaEngine
import org.bouncycastle.crypto.engines.XChaCha20Engine
import org.bouncycastle.crypto.params.KeyParameter
import org.bouncycastle.crypto.params.ParametersWithIV
import org.bouncycastle.jce.provider.BouncyCastleProvider

private val plaintext = "chacha20 sample".toByteArray()

private fun randomBytes(size: Int): ByteArray = ByteArray(size).also { SecureRandom().nextBytes(it) }

fun chacha20WithJca(): ByteArray {
    val keyGenerator = KeyGenerator.getInstance("ChaCha20")
    keyGenerator.init(256)
    val key = keyGenerator.generateKey()
    val cipher = Cipher.getInstance("ChaCha20")
    cipher.init(Cipher.ENCRYPT_MODE, key, ChaCha20ParameterSpec(randomBytes(12), 1))
    return cipher.doFinal(plaintext)
}

fun chacha20WithJcaTransformationAndSecretKeySpec(): ByteArray {
    val key = SecretKeySpec(randomBytes(32), "ChaCha20")
    val cipher = Cipher.getInstance("ChaCha20/None/NoPadding")
    cipher.init(Cipher.ENCRYPT_MODE, key, ChaCha20ParameterSpec(randomBytes(12), 0))
    return cipher.doFinal(plaintext)
}

fun chacha20WithBouncyCastleProvider(): ByteArray {
    Security.addProvider(BouncyCastleProvider())
    val keyGenerator = KeyGenerator.getInstance("ChaCha7539", "BC")
    keyGenerator.init(256)
    val key = keyGenerator.generateKey()
    val cipher = Cipher.getInstance("ChaCha7539", "BC")
    cipher.init(Cipher.ENCRYPT_MODE, key, IvParameterSpec(randomBytes(12)))
    return cipher.doFinal(plaintext)
}

fun chacha20OriginalWithBouncyCastleProvider(): ByteArray {
    Security.addProvider(BouncyCastleProvider())
    val key = SecretKeySpec(randomBytes(32), "ChaCha")
    val cipher = Cipher.getInstance("ChaCha", "BC")
    cipher.init(Cipher.ENCRYPT_MODE, key, IvParameterSpec(randomBytes(8)))
    return cipher.doFinal(plaintext)
}

fun chacha20WithBouncyCastleLightweight7539(): ByteArray {
    val engine = ChaCha7539Engine()
    engine.init(true, ParametersWithIV(KeyParameter(randomBytes(32)), randomBytes(12)))
    val ciphertext = ByteArray(plaintext.size)
    engine.processBytes(plaintext, 0, plaintext.size, ciphertext, 0)
    return ciphertext
}

fun chacha20WithBouncyCastleLightweightOriginal(): ByteArray {
    val engine = ChaChaEngine(20)
    engine.init(true, ParametersWithIV(KeyParameter(randomBytes(32)), randomBytes(8)))
    val ciphertext = ByteArray(plaintext.size)
    engine.processBytes(plaintext, 0, plaintext.size, ciphertext, 0)
    return ciphertext
}

fun xchacha20WithBouncyCastleLightweight(): ByteArray {
    val engine = XChaCha20Engine()
    engine.init(true, ParametersWithIV(KeyParameter(randomBytes(32)), randomBytes(24)))
    val ciphertext = ByteArray(plaintext.size)
    engine.processBytes(plaintext, 0, plaintext.size, ciphertext, 0)
    return ciphertext
}

@OptIn(ExperimentalUnsignedTypes::class)
fun chacha20WithKotlinMultiplatformLibsodium() {
    LibsodiumInitializer.initializeWithCallback {
        val message = "chacha20 sample".encodeToUByteArray()
        val key = Stream.chacha20Keygen()
        val nonce = LibsodiumRandom.buf(crypto_stream_chacha20_ietf_NONCEBYTES)
        val ciphertext = Stream.chacha20IetfXor(message, nonce, key)
        println(ciphertext.size)
    }
}

fun chacha20WithLazysodium(): String {
    val sodium = LazySodiumJava(SodiumJava())
    val key = sodium.cryptoStreamKeygen(Method.CHACHA20_IETF)
    val nonce = sodium.randomBytesBuf(12)
    return sodium.cryptoStreamXor("chacha20 sample", nonce, key, Method.CHACHA20_IETF)
}

fun chacha20WithLazysodiumNative(): ByteArray {
    val sodium = LazySodiumJava(SodiumJava())
    val key = ByteArray(32)
    sodium.cryptoStreamChaCha20IetfKeygen(key)
    val nonce = sodium.randomBytesBuf(12)
    val ciphertext = ByteArray(plaintext.size)
    sodium.cryptoStreamChaCha20IetfXor(ciphertext, plaintext, plaintext.size.toLong(), nonce, key)
    return ciphertext
}
