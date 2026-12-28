plugins {
    java
}

java {
    toolchain {
        languageVersion.set(JavaLanguageVersion.of(21))
    }
}

tasks.withType<JavaCompile>().configureEach {
    options.release.set(17)
    options.encoding = "UTF-8"
}

repositories {
    mavenCentral()
    maven("https://repo.papermc.io/repository/maven-public/")
}

val bundle: Configuration by configurations.creating {
    isCanBeConsumed = false
    isCanBeResolved = true
}

configurations.named("implementation") {
    extendsFrom(bundle)
}

dependencies {
    bundle(project(":core"))
    bundle(project(":adapters:common-adapter"))

    compileOnly("net.md-5:bungeecord-api:1.21-R0.4")
}

tasks.jar {
    dependsOn(bundle)
    archiveBaseName.set("centralcorp-auth-guard-bungeecord")
    duplicatesStrategy = DuplicatesStrategy.EXCLUDE
    from(bundle.map { if (it.isDirectory) it else zipTree(it) }) {
        exclude("META-INF/MANIFEST.MF")
    }
}
