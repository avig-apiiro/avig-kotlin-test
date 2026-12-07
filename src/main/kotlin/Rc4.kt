package crypto.rc4

import com.itextpdf.kernel.pdf.EncryptionConstants
import com.itextpdf.kernel.pdf.PdfDocument
import com.itextpdf.kernel.pdf.PdfWriter
import com.itextpdf.kernel.pdf.WriterProperties
import java.io.ByteArrayOutputStream
import java.security.KeyPairGenerator
import java.security.PrivateKey
import java.security.SecureRandom
import java.security.Security
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.PBEKeySpec
import javax.crypto.spec.PBEParameterSpec
import javax.crypto.spec.SecretKeySpec
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLParameters
import javax.net.ssl.SSLSocket
import okhttp3.CipherSuite
import okhttp3.ConnectionSpec
import okhttp3.OkHttpClient
import org.apache.poi.hssf.record.crypto.Biff8EncryptionKey
import org.apache.poi.hssf.usermodel.HSSFWorkbook
import org.apache.poi.poifs.crypt.EncryptionInfo
import org.apache.poi.poifs.crypt.EncryptionMode
import org.apache.poi.poifs.filesystem.POIFSFileSystem
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers
import org.bouncycastle.crypto.engines.RC4Engine
import org.bouncycastle.crypto.params.KeyParameter
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.bouncycastle.pkcs.jcajce.JcaPKCS8EncryptedPrivateKeyInfoBuilder
import org.bouncycastle.pkcs.jcajce.JcePKCSPBEOutputEncryptorBuilder
import org.jasypt.encryption.pbe.StandardPBEStringEncryptor

private val plaintext = "rc4 sample payload".toByteArray()
private val password = "sample-password".toCharArray()

private fun randomBytes(size: Int): ByteArray = ByteArray(size).also { SecureRandom().nextBytes(it) }

private fun samplePrivateKey(): PrivateKey {
    val keyPairGenerator = KeyPairGenerator.getInstance("RSA")
    keyPairGenerator.initialize(2048)
    return keyPairGenerator.generateKeyPair().private
}

fun rc4WithJca(): ByteArray {
    val keyGenerator = KeyGenerator.getInstance("ARCFOUR")
    keyGenerator.init(128)
    val key = keyGenerator.generateKey()
    val cipher = Cipher.getInstance("RC4")
    cipher.init(Cipher.ENCRYPT_MODE, key)
    return cipher.doFinal(plaintext)
}

fun rc4WithJcaSecretKeySpec(): ByteArray {
    val key = SecretKeySpec(randomBytes(16), "RC4")
    val cipher = Cipher.getInstance("ARCFOUR/ECB/NoPadding")
    cipher.init(Cipher.ENCRYPT_MODE, key)
    return cipher.doFinal(plaintext)
}

fun rc4WithJcaPasswordBasedEncryption(): ByteArray {
    val salt = randomBytes(8)
    val key = SecretKeyFactory.getInstance("PBEWithSHA1AndRC4_128").generateSecret(PBEKeySpec(password))
    val cipher = Cipher.getInstance("PBEWithSHA1AndRC4_128")
    cipher.init(Cipher.ENCRYPT_MODE, key, PBEParameterSpec(salt, 10_000))
    return cipher.doFinal(plaintext)
}

fun rc4WithBouncyCastleProvider(): ByteArray {
    Security.addProvider(BouncyCastleProvider())
    val keyGenerator = KeyGenerator.getInstance("ARC4", "BC")
    keyGenerator.init(128)
    val key = keyGenerator.generateKey()
    val cipher = Cipher.getInstance("ARC4", "BC")
    cipher.init(Cipher.ENCRYPT_MODE, key)
    return cipher.doFinal(plaintext)
}

fun rc4PasswordBasedEncryptionWithBouncyCastleProvider(): ByteArray {
    Security.addProvider(BouncyCastleProvider())
    val salt = randomBytes(8)
    val keyFactory = SecretKeyFactory.getInstance("PBEWITHSHAAND128BITRC4", "BC")
    val key = keyFactory.generateSecret(PBEKeySpec(password))
    val cipher = Cipher.getInstance("PBEWITHSHAAND128BITRC4", "BC")
    cipher.init(Cipher.ENCRYPT_MODE, key, PBEParameterSpec(salt, 2048))
    return cipher.doFinal(plaintext)
}

fun rc4WithBouncyCastleLightweight(): ByteArray {
    val engine = RC4Engine()
    engine.init(true, KeyParameter(randomBytes(16)))
    val output = ByteArray(plaintext.size)
    engine.processBytes(plaintext, 0, plaintext.size, output, 0)
    return output
}

fun rc4WithBouncyCastlePkcs8Jce(): ByteArray {
    Security.addProvider(BouncyCastleProvider())
    val encryptor = JcePKCSPBEOutputEncryptorBuilder(PKCSObjectIdentifiers.pbeWithSHAAnd128BitRC4)
        .setProvider("BC")
        .build(password)
    return JcaPKCS8EncryptedPrivateKeyInfoBuilder(samplePrivateKey()).build(encryptor).encoded
}

fun rc4WithJasyptStandardPbeEncryptor(): String {
    val encryptor = StandardPBEStringEncryptor()
    encryptor.setAlgorithm("PBEWithSHA1AndRC4_128")
    encryptor.setPassword("sample-password")
    return encryptor.encrypt("sample plaintext")
}

fun rc4WithApachePoiBinaryRc4(): ByteArray {
    val encryptionInfo = EncryptionInfo(EncryptionMode.binaryRC4)
    val encryptor = encryptionInfo.encryptor
    encryptor.confirmPassword("sample-password")
    return POIFSFileSystem().use { fileSystem ->
        encryptor.getDataStream(fileSystem).use { it.write(plaintext) }
        ByteArrayOutputStream().also { fileSystem.writeFilesystem(it) }.toByteArray()
    }
}

fun rc4WithApachePoiHssfCryptoApi(): ByteArray {
    Biff8EncryptionKey.setCurrentUserPassword("sample-password")
    try {
        return HSSFWorkbook().use { workbook ->
            workbook.createSheet("sample").createRow(0).createCell(0).setCellValue("sample plaintext")
            ByteArrayOutputStream().also { workbook.write(it) }.toByteArray()
        }
    } finally {
        Biff8EncryptionKey.setCurrentUserPassword(null)
    }
}

fun rc4WithITextPdfStandardEncryption(): ByteArray {
    val output = ByteArrayOutputStream()
    val properties = WriterProperties().setStandardEncryption(
        "user".toByteArray(),
        "owner".toByteArray(),
        EncryptionConstants.ALLOW_PRINTING,
        EncryptionConstants.STANDARD_ENCRYPTION_128,
    )
    PdfDocument(PdfWriter(output, properties)).use { it.addNewPage() }
    return output.toByteArray()
}

fun rc4CipherSuiteWithJsse(): SSLSocket {
    val context = SSLContext.getInstance("TLSv1.2")
    context.init(null, null, null)
    val socket = context.socketFactory.createSocket() as SSLSocket
    socket.sslParameters = SSLParameters(
        arrayOf("TLS_RSA_WITH_RC4_128_SHA", "TLS_ECDHE_RSA_WITH_RC4_128_SHA"),
        arrayOf("TLSv1.2"),
    )
    return socket
}

fun rc4CipherSuiteWithOkHttp(): OkHttpClient {
    val connectionSpec = ConnectionSpec.Builder(ConnectionSpec.COMPATIBLE_TLS)
        .cipherSuites(CipherSuite.TLS_RSA_WITH_RC4_128_SHA, CipherSuite.TLS_ECDHE_RSA_WITH_RC4_128_SHA)
        .build()
    return OkHttpClient.Builder()
        .connectionSpecs(listOf(connectionSpec))
        .build()
}
