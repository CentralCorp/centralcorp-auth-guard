plugins {
    id("net.neoforged.moddev") version "2.0.152"
}

version = property("mod_version").toString()
group = property("maven_group").toString()

base {
    archivesName.set(property("archives_base_name").toString())
}

repositories {
    mavenCentral()
    maven("https://maven.neoforged.net/releases")
}

neoForge {
    version = property("neo_version").toString()
}

dependencies {
    implementation("gg.centralcorp.authguard:core:27.1.0")
    implementation("gg.centralcorp.authguard:common-adapter:27.1.0")
    jarJar("gg.centralcorp.authguard:core:[27.1.0,28.0.0)")
    jarJar("gg.centralcorp.authguard:common-adapter:[27.1.0,28.0.0)")
}

java {
    toolchain {
        languageVersion.set(JavaLanguageVersion.of(17))
    }
}

tasks.withType<JavaCompile>().configureEach {
    options.release.set(17)
    options.encoding = "UTF-8"
}
