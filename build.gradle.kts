plugins {
    kotlin("jvm") version "2.3.20"
}

group = "com.apiiro.smoke"
version = "1.0-SNAPSHOT"

repositories {
    mavenCentral()
    google()
}

val androidAar: Configuration by configurations.creating {
    isTransitive = false
}

dependencies {
    implementation("org.bouncycastle:bcprov-jdk18on:1.85")
    implementation("org.bouncycastle:bcpkix-jdk18on:1.85")
    implementation("org.bouncycastle:bcpg-jdk18on:1.85")
    implementation("org.bouncycastle:bcutil-jdk18on:1.85")
    implementation("com.google.crypto.tink:tink:1.24.0")
    implementation("dev.whyoleg.cryptography:cryptography-core:0.6.0")
    implementation("dev.whyoleg.cryptography:cryptography-provider-jdk:0.6.0")
    implementation("com.ionspin.kotlin:multiplatform-crypto-libsodium-bindings:0.9.6")
    implementation("com.goterl:lazysodium-java:5.2.0")
    implementation("net.java.dev.jna:jna:5.17.0")
    implementation("com.soywiz.korge:korlibs-crypto:5.4.0")
    implementation("io.ktor:ktor-server-sessions:3.0.3")
    implementation("org.springframework.security:spring-security-crypto:6.4.2")
    implementation("org.jasypt:jasypt:1.9.3")
    implementation("org.apache.shiro:shiro-crypto-cipher:2.0.5")
    implementation("commons-codec:commons-codec:1.17.1")
    implementation("com.nimbusds:nimbus-jose-jwt:9.48")
    implementation("io.jsonwebtoken:jjwt-api:0.12.6")
    runtimeOnly("io.jsonwebtoken:jjwt-impl:0.12.6")
    runtimeOnly("io.jsonwebtoken:jjwt-jackson:0.12.6")
    implementation("com.auth0:java-jwt:4.5.0")
    implementation("org.bitbucket.b_c:jose4j:0.9.6")
    implementation("net.i2p.crypto:eddsa:0.3.0")
    implementation("fr.acinq.secp256k1:secp256k1-kmp-jvm:0.15.0")
    implementation("fr.acinq.secp256k1:secp256k1-kmp-jni-jvm:0.15.0")
    implementation("org.web3j:core:4.12.2")
    implementation("com.github.mwiede:jsch:0.2.21")
    implementation("org.conscrypt:conscrypt-openjdk-uber:2.8.0")
    implementation("aws.sdk.kotlin:kms:1.9.53")
    implementation("software.amazon.awssdk:kms:2.60.0")
    implementation("com.azure:azure-security-keyvault-keys:4.9.1")
    implementation("com.google.cloud:google-cloud-kms:2.106.0")
    implementation("org.apache.poi:poi:5.3.0")
    implementation("com.itextpdf:kernel:8.0.5")
    implementation("com.squareup.okhttp3:okhttp:4.12.0")
    implementation("org.jetbrains.kotlin:kotlin-reflect:2.3.20")
    compileOnly("org.robolectric:android-all:17-robolectric-16653203")
    androidAar("androidx.security:security-crypto:1.1.0@aar")
    compileOnly(files(provider { androidAar.map { zipTree(it).matching { include("classes.jar") }.singleFile } }))
    testImplementation(kotlin("test"))
}

kotlin {
    jvmToolchain(24)
}

tasks.test {
    useJUnitPlatform()
}
