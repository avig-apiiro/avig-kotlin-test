package crypto.mldsa

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import aws.sdk.kotlin.services.kms.KmsClient
import aws.sdk.kotlin.services.kms.createKey
import aws.sdk.kotlin.services.kms.model.KeySpec
import aws.sdk.kotlin.services.kms.model.KeyUsageType
import aws.sdk.kotlin.services.kms.model.MessageType
import aws.sdk.kotlin.services.kms.model.SignRequest
import aws.sdk.kotlin.services.kms.model.SigningAlgorithmSpec
import com.google.cloud.kms.v1.AsymmetricSignRequest
import com.google.cloud.kms.v1.CryptoKey
import com.google.cloud.kms.v1.CryptoKeyVersion
import com.google.cloud.kms.v1.CryptoKeyVersionName
import com.google.cloud.kms.v1.CryptoKeyVersionTemplate
import com.google.cloud.kms.v1.KeyManagementServiceClient
import com.google.cloud.kms.v1.KeyRingName
import com.google.crypto.tink.KeyTemplates
import com.google.crypto.tink.KeysetHandle
import com.google.crypto.tink.PublicKeySign
import com.google.crypto.tink.RegistryConfiguration
import com.google.crypto.tink.jwt.JwtMlDsaParameters
import com.google.crypto.tink.jwt.JwtPublicKeySign
import com.google.crypto.tink.jwt.JwtSignatureConfig
import com.google.crypto.tink.jwt.RawJwt
import com.google.crypto.tink.signature.MlDsaParameters
import com.google.crypto.tink.signature.MlDsaPrivateKey
import com.google.crypto.tink.signature.MlDsaSignKeyManager
import com.google.crypto.tink.signature.PredefinedSignatureParameters
import com.google.crypto.tink.signature.subtle.MlDsaSigner as TinkMlDsaSigner
import com.google.crypto.tink.signature.subtle.MlDsaVerifier as TinkMlDsaVerifier
import com.google.protobuf.ByteString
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
import org.bouncycastle.crypto.generators.MLDSAKeyPairGenerator
import org.bouncycastle.crypto.params.MLDSAKeyGenerationParameters
import org.bouncycastle.crypto.params.MLDSAParameters
import org.bouncycastle.crypto.params.MLDSAPrivateKeyParameters
import org.bouncycastle.crypto.params.MLDSAPublicKeyParameters
import org.bouncycastle.crypto.params.ParametersWithContext
import org.bouncycastle.crypto.signers.MLDSASigner
import org.bouncycastle.jcajce.spec.ContextParameterSpec
import org.bouncycastle.jcajce.spec.MLDSAParameterSpec
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import org.bouncycastle.pqc.crypto.crystals.dilithium.DilithiumKeyGenerationParameters
import org.bouncycastle.pqc.crypto.crystals.dilithium.DilithiumKeyPairGenerator
import org.bouncycastle.pqc.crypto.crystals.dilithium.DilithiumParameters
import org.bouncycastle.pqc.crypto.crystals.dilithium.DilithiumPrivateKeyParameters
import org.bouncycastle.pqc.crypto.crystals.dilithium.DilithiumPublicKeyParameters
import org.bouncycastle.pqc.crypto.crystals.dilithium.DilithiumSigner
import org.bouncycastle.pqc.crypto.mldsa.HashMLDSASigner as PqcHashMLDSASigner
import org.bouncycastle.pqc.crypto.mldsa.MLDSAKeyGenerationParameters as PqcMLDSAKeyGenerationParameters
import org.bouncycastle.pqc.crypto.mldsa.MLDSAKeyPairGenerator as PqcMLDSAKeyPairGenerator
import org.bouncycastle.pqc.crypto.mldsa.MLDSAParameters as PqcMLDSAParameters
import org.bouncycastle.pqc.crypto.mldsa.MLDSAPrivateKeyParameters as PqcMLDSAPrivateKeyParameters
import org.bouncycastle.pqc.crypto.mldsa.MLDSAPublicKeyParameters as PqcMLDSAPublicKeyParameters
import org.bouncycastle.pqc.jcajce.provider.BouncyCastlePQCProvider
import org.bouncycastle.pqc.jcajce.spec.DilithiumParameterSpec
import software.amazon.awssdk.core.SdkBytes
import software.amazon.awssdk.services.kms.model.CreateKeyRequest as AwsJavaCreateKeyRequest
import software.amazon.awssdk.services.kms.model.KeySpec as AwsJavaKeySpec
import software.amazon.awssdk.services.kms.model.KeyUsageType as AwsJavaKeyUsageType
import software.amazon.awssdk.services.kms.model.MessageType as AwsJavaMessageType
import software.amazon.awssdk.services.kms.model.SignRequest as AwsJavaSignRequest
import software.amazon.awssdk.services.kms.model.SigningAlgorithmSpec as AwsJavaSigningAlgorithmSpec
import software.amazon.awssdk.services.kms.KmsClient as AwsJavaKmsClient

private val message = "sample message".toByteArray()
private val signingContext = "sample context".toByteArray()

fun mldsaWithJca(): ByteArray {
    val keyPairGenerator = KeyPairGenerator.getInstance("ML-DSA")
    keyPairGenerator.initialize(NamedParameterSpec.ML_DSA_65)
    val keyPair = keyPairGenerator.generateKeyPair()
    val signer = Signature.getInstance("ML-DSA")
    signer.initSign(keyPair.private)
    signer.update(message)
    return signer.sign()
}

fun mldsaWithJcaNamedParameterSpec(): Boolean {
    val keyPairGenerator = KeyPairGenerator.getInstance("ML-DSA")
    keyPairGenerator.initialize(NamedParameterSpec("ML-DSA-44"))
    val keyPair = keyPairGenerator.generateKeyPair()
    val signer = Signature.getInstance("ML-DSA-44")
    signer.initSign(keyPair.private)
    signer.update(message)
    val signature = signer.sign()

    val keyFactory = KeyFactory.getInstance("ML-DSA")
    val publicKey = keyFactory.generatePublic(X509EncodedKeySpec(keyPair.public.encoded))
    val verifier = Signature.getInstance("ML-DSA")
    verifier.initVerify(publicKey)
    verifier.update(message)
    return verifier.verify(signature)
}

fun mldsaWithJcaBouncyCastleProvider(): ByteArray {
    Security.addProvider(BouncyCastleProvider())
    val keyPairGenerator = KeyPairGenerator.getInstance("ML-DSA", "BC")
    keyPairGenerator.initialize(MLDSAParameterSpec.ml_dsa_65, SecureRandom())
    val keyPair = keyPairGenerator.generateKeyPair()
    val signer = Signature.getInstance("ML-DSA", "BC")
    signer.initSign(keyPair.private)
    signer.setParameter(ContextParameterSpec(signingContext))
    signer.update(message)
    return signer.sign()
}

fun mldsaWithJcaBouncyCastleHashMlDsa(): Boolean {
    Security.addProvider(BouncyCastleProvider())
    val keyPairGenerator = KeyPairGenerator.getInstance("HASH-ML-DSA", "BC")
    keyPairGenerator.initialize(MLDSAParameterSpec.ml_dsa_87_with_sha512, SecureRandom())
    val keyPair = keyPairGenerator.generateKeyPair()
    val signer = Signature.getInstance("ML-DSA-87-WITH-SHA512", "BC")
    signer.initSign(keyPair.private)
    signer.update(message)
    val signature = signer.sign()

    val keyFactory = KeyFactory.getInstance("HASH-ML-DSA", "BC")
    val publicKey = keyFactory.generatePublic(X509EncodedKeySpec(keyPair.public.encoded))
    val verifier = Signature.getInstance("ML-DSA-87-WITH-SHA512", "BC")
    verifier.initVerify(publicKey)
    verifier.update(message)
    return verifier.verify(signature)
}

fun mldsaWithJcaBouncyCastlePqcDilithium(): ByteArray {
    Security.addProvider(BouncyCastlePQCProvider())
    val keyPairGenerator = KeyPairGenerator.getInstance("Dilithium", "BCPQC")
    keyPairGenerator.initialize(DilithiumParameterSpec.dilithium3, SecureRandom())
    val keyPair = keyPairGenerator.generateKeyPair()
    val signer = Signature.getInstance("Dilithium", "BCPQC")
    signer.initSign(keyPair.private)
    signer.update(message)
    return signer.sign()
}

fun mldsaWithBouncyCastleLightweight(): Boolean {
    val keyPairGenerator = MLDSAKeyPairGenerator()
    keyPairGenerator.init(MLDSAKeyGenerationParameters(SecureRandom(), MLDSAParameters.ml_dsa_65))
    val keyPair = keyPairGenerator.generateKeyPair()

    val signer = MLDSASigner()
    signer.init(true, ParametersWithContext(keyPair.private as MLDSAPrivateKeyParameters, signingContext))
    signer.update(message, 0, message.size)
    val signature = signer.generateSignature()

    val publicKey = keyPair.public as MLDSAPublicKeyParameters
    val verifier = MLDSASigner()
    verifier.init(false, ParametersWithContext(publicKey, signingContext))
    verifier.update(message, 0, message.size)
    return verifier.verifySignature(signature)
}

fun mldsaWithBouncyCastlePqcLightweight(): Boolean {
    val keyPairGenerator = PqcMLDSAKeyPairGenerator()
    keyPairGenerator.init(PqcMLDSAKeyGenerationParameters(SecureRandom(), PqcMLDSAParameters.ml_dsa_44_with_sha512))
    val keyPair = keyPairGenerator.generateKeyPair()

    val signer = PqcHashMLDSASigner()
    signer.init(true, keyPair.private as PqcMLDSAPrivateKeyParameters)
    signer.update(message, 0, message.size)
    val signature = signer.generateSignature()

    val verifier = PqcHashMLDSASigner()
    verifier.init(false, keyPair.public as PqcMLDSAPublicKeyParameters)
    verifier.update(message, 0, message.size)
    return verifier.verifySignature(signature)
}

fun mldsaWithBouncyCastleDilithiumLightweight(): Boolean {
    val keyPairGenerator = DilithiumKeyPairGenerator()
    keyPairGenerator.init(DilithiumKeyGenerationParameters(SecureRandom(), DilithiumParameters.dilithium3))
    val keyPair = keyPairGenerator.generateKeyPair()

    val signer = DilithiumSigner()
    signer.init(true, keyPair.private as DilithiumPrivateKeyParameters)
    val signature = signer.generateSignature(message)

    val verifier = DilithiumSigner()
    verifier.init(false, keyPair.public as DilithiumPublicKeyParameters)
    return verifier.verifySignature(message, signature)
}

fun mldsaWithBouncyCastleCertificateSigner(): ByteArray {
    Security.addProvider(BouncyCastleProvider())
    val keyPairGenerator = KeyPairGenerator.getInstance("ML-DSA-65", "BC")
    val keyPair = keyPairGenerator.generateKeyPair()
    val contentSigner = JcaContentSignerBuilder("ML-DSA-65").setProvider("BC").build(keyPair.private)
    val name = X500Name("CN=Sample ML-DSA Certificate")
    val notBefore = Date()
    val notAfter = Date(notBefore.time + 365L * 24 * 60 * 60 * 1000)
    val certificate = JcaX509v3CertificateBuilder(name, BigInteger.ONE, notBefore, notAfter, name, keyPair.public)
        .build(contentSigner)
    return certificate.encoded
}

fun mldsaWithAndroidKeystore(): ByteArray {
    val keyGenParameterSpec = KeyGenParameterSpec.Builder(
        "sample-mldsa-key",
        KeyProperties.PURPOSE_SIGN or KeyProperties.PURPOSE_VERIFY,
    ).build()
    val keyPairGenerator = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_ML_DSA_65, "AndroidKeyStore")
    keyPairGenerator.initialize(keyGenParameterSpec)
    val keyPair = keyPairGenerator.generateKeyPair()
    val signer = Signature.getInstance("ML-DSA")
    signer.initSign(keyPair.private)
    signer.update(message)
    return signer.sign()
}

fun mldsaWithGoogleTink(): ByteArray {
    MlDsaSignKeyManager.registerPair()
    val keysetHandle = KeysetHandle.generateNew(PredefinedSignatureParameters.ML_DSA_65)
    val signer = keysetHandle.getPrimitive(RegistryConfiguration.get(), PublicKeySign::class.java)
    return signer.sign(message)
}

fun mldsaWithGoogleTinkKeyTemplate(): ByteArray {
    MlDsaSignKeyManager.registerPair()
    val keysetHandle = KeysetHandle.generateNew(KeyTemplates.get("ML_DSA_65_RAW"))
    val signer = keysetHandle.getPrimitive(RegistryConfiguration.get(), PublicKeySign::class.java)
    return signer.sign(message)
}

fun mldsaWithGoogleTinkSubtle() {
    MlDsaSignKeyManager.registerPair()
    val parameters = MlDsaParameters.create(MlDsaParameters.MlDsaInstance.ML_DSA_65, MlDsaParameters.Variant.NO_PREFIX)
    val privateKey = KeysetHandle.generateNew(parameters).primary.key as MlDsaPrivateKey
    val signer = TinkMlDsaSigner.create(privateKey)
    val signature = signer.sign(message)
    val verifier = TinkMlDsaVerifier.create(privateKey.publicKey)
    verifier.verify(signature, message)
}

fun mldsaWithGoogleTinkJwt(): String {
    JwtSignatureConfig.register()
    val parameters = JwtMlDsaParameters.create(
        JwtMlDsaParameters.KidStrategy.IGNORED,
        JwtMlDsaParameters.Algorithm.ML_DSA_65,
    )
    val keysetHandle = KeysetHandle.generateNew(parameters)
    val signer = keysetHandle.getPrimitive(RegistryConfiguration.get(), JwtPublicKeySign::class.java)
    val rawJwt = RawJwt.newBuilder().setIssuer("sample-issuer").withoutExpiration().build()
    return signer.signAndEncode(rawJwt)
}

suspend fun mldsaWithAwsKmsKotlinSdk(): ByteArray? {
    KmsClient { region = "us-east-1" }.use { kms ->
        val createdKey = kms.createKey {
            keySpec = KeySpec.MlDsa65
            keyUsage = KeyUsageType.SignVerify
        }
        val payload = message
        val request = SignRequest {
            keyId = createdKey.keyMetadata?.keyId
            this.message = payload
            messageType = MessageType.Raw
            signingAlgorithm = SigningAlgorithmSpec.MlDsaShake256
        }
        return kms.sign(request).signature
    }
}

fun mldsaWithAwsKmsJavaSdk(): ByteArray {
    AwsJavaKmsClient.create().use { kms ->
        val createKeyRequest = AwsJavaCreateKeyRequest.builder()
            .keySpec(AwsJavaKeySpec.ML_DSA_65)
            .keyUsage(AwsJavaKeyUsageType.SIGN_VERIFY)
            .build()
        val keyId = kms.createKey(createKeyRequest).keyMetadata().keyId()
        val signRequest = AwsJavaSignRequest.builder()
            .keyId(keyId)
            .message(SdkBytes.fromByteArray(message))
            .messageType(AwsJavaMessageType.RAW)
            .signingAlgorithm(AwsJavaSigningAlgorithmSpec.ML_DSA_SHAKE_256)
            .build()
        return kms.sign(signRequest).signature().asByteArray()
    }
}

fun mldsaWithGoogleCloudKms(projectId: String, locationId: String, keyRingId: String): ByteArray {
    KeyManagementServiceClient.create().use { client ->
        val cryptoKey = CryptoKey.newBuilder()
            .setPurpose(CryptoKey.CryptoKeyPurpose.ASYMMETRIC_SIGN)
            .setVersionTemplate(
                CryptoKeyVersionTemplate.newBuilder()
                    .setAlgorithm(CryptoKeyVersion.CryptoKeyVersionAlgorithm.PQ_SIGN_ML_DSA_65),
            )
            .build()
        client.createCryptoKey(KeyRingName.of(projectId, locationId, keyRingId), "sample-mldsa-key", cryptoKey)
        val versionName = CryptoKeyVersionName.of(projectId, locationId, keyRingId, "sample-mldsa-key", "1")
        val request = AsymmetricSignRequest.newBuilder()
            .setName(versionName.toString())
            .setData(ByteString.copyFrom(message))
            .build()
        return client.asymmetricSign(request).signature.toByteArray()
    }
}
