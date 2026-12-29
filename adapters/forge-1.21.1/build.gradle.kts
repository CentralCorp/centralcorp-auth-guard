plugins {
    id("net.minecraftforge.gradle") version "6.0.54"
}

version = property("mod_version").toString()
group = property("maven_group").toString()

base {
    archivesName.set(property("archives_base_name").toString())
}

java {
    sourceCompatibility = JavaVersion.VERSION_21
    targetCompatibility = JavaVersion.VERSION_21
}

minecraft {
    mappings("official", property("minecraft_version").toString())
}

repositories {
    mavenCentral()
    maven("https://maven.minecraftforge.net/")
}

jarJar.enable()

dependencies {
    minecraft("net.minecraftforge:forge:${property("minecraft_version")}-${property("forge_version")}")

    implementation("gg.centralcorp.authguard:core:1.0.0")
    implementation("gg.centralcorp.authguard:common-adapter:1.0.0")
    jarJar("gg.centralcorp.authguard:core:[1.0.0,2.0.0)") {
        jarJar.ranged(this, "[1.0.0,2.0.0)")
    }
    jarJar("gg.centralcorp.authguard:common-adapter:[1.0.0,2.0.0)") {
        jarJar.ranged(this, "[1.0.0,2.0.0)")
    }
}

tasks.withType<JavaCompile>().configureEach {
    options.release.set(21)
    options.encoding = "UTF-8"
}
