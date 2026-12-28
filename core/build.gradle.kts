plugins {
    `java-library`
    `maven-publish`
}

java {
    toolchain {
        languageVersion.set(JavaLanguageVersion.of(21))
    }
}

tasks.withType<JavaCompile>().configureEach {
    options.release.set(8)
    options.encoding = "UTF-8"
}

// ZERO external runtime dependencies: runs on MC 1.7.10 (Java 8) through MC 1.21+ (Java 21).
dependencies {
    testImplementation(platform("org.junit:junit-bom:5.11.3"))
    testImplementation("org.junit.jupiter:junit-jupiter")
    testRuntimeOnly("org.junit.platform:junit-platform-launcher")
}

tasks.test {
    useJUnitPlatform()
    testLogging {
        events("passed", "skipped", "failed")
    }
}

tasks.jar {
    archiveBaseName.set("centralcorp-auth-guard-core")
}

publishing {
    publications {
        create<MavenPublication>("mavenJava") {
            artifactId = "core"
            from(components["java"])
        }
    }
}
