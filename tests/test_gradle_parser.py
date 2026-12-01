import pytest

from scanner.gradle_parser import (
    is_literal_version,
    parse_gradle_build,
    parse_gradle_catalog,
)


@pytest.mark.parametrize(
    "version",
    [
        "1.0.0",
        "2.14.1",
        "5.3.7",
        "1.0-RC1",
        "2.0-SNAPSHOT",
    ],
)
def test_literal_version(version):
    assert is_literal_version(version)


@pytest.mark.parametrize(
    "version",
    [
        "",
        None,
        "$version",
        "${libraryVersion}",
        "1.+",
        "latest.release",
        "[1.0,2.0)",
        "*",
    ],
)
def test_non_literal_version(version):
    assert not is_literal_version(version)


@pytest.mark.parametrize(
    "declaration",
    [
        "implementation 'org.example:library:1.0.0'",
        'implementation("org.example:library:1.0.0")',
        'testImplementation("org.example:library:1.0.0")',
        'runtimeOnly("org.example:library:1.0.0")',
        'api("org.example:library:1.0.0")',
        'compileOnly("org.example:library:1.0.0")',
    ],
)
def test_parse_gradle_build(declaration):
    content = (
        "dependencies {\n"
        f"    {declaration}\n"
        "}\n"
    )

    assert parse_gradle_build(content) == [{
        "name": "org.example:library",
        "version": "1.0.0",
        "line": 2,
    }]


def test_parse_gradle_multiple_dependencies():
    content = """
dependencies {
    implementation("org.apache.logging.log4j:log4j-core:2.14.1")
    implementation("org.apache.commons:commons-text:1.9")
}
"""

    dependencies = parse_gradle_build(content)

    assert len(dependencies) == 2

    assert dependencies[0]["name"] == (
        "org.apache.logging.log4j:log4j-core"
    )

    assert dependencies[1]["version"] == "1.9"


def test_parse_gradle_ignores_dynamic_versions():
    content = """
dependencies {
    implementation("org.example:first:$version")
    implementation("org.example:second:1.+")
    implementation("org.example:third:latest.release")
    implementation("org.example:fourth")
}
"""

    assert parse_gradle_build(content) == []


def test_parse_gradle_ignores_comments():
    content = """
dependencies {
    // implementation("org.example:first:1.0")
    /*
    implementation("org.example:second:2.0")
    */
    implementation("org.example:third:3.0")
}
"""

    dependencies = parse_gradle_build(content)

    assert dependencies == [{
        "name": "org.example:third",
        "version": "3.0",
        "line": 7,
    }]


def test_parse_gradle_catalog_string():
    content = """
[libraries]
log4j = "org.apache.logging.log4j:log4j-core:2.14.1"
"""

    assert parse_gradle_catalog(content) == [{
        "name": "org.apache.logging.log4j:log4j-core",
        "version": "2.14.1",
        "line": 3,
    }]


def test_parse_gradle_catalog_module():
    content = """
[libraries]
log4j = { module = "org.apache.logging.log4j:log4j-core", version = "2.14.1" }
"""

    dependencies = parse_gradle_catalog(content)

    assert len(dependencies) == 1
    assert dependencies[0]["version"] == "2.14.1"


def test_parse_gradle_catalog_group_and_name():
    content = """
[libraries]
example = { group = "org.example", name = "library", version = "1.0" }
"""

    dependencies = parse_gradle_catalog(content)

    assert dependencies[0]["name"] == "org.example:library"


def test_parse_gradle_catalog_version_reference():
    content = """
[versions]
log4j = "2.14.1"

[libraries]
log4j = { module = "org.apache.logging.log4j:log4j-core", version.ref = "log4j" }
"""

    assert parse_gradle_catalog(content) == [{
        "name": "org.apache.logging.log4j:log4j-core",
        "version": "2.14.1",
        "line": 6,
    }]


def test_parse_gradle_catalog_unresolved_reference():
    content = """
[libraries]
example = { module = "org.example:library", version.ref = "missing" }
"""

    assert parse_gradle_catalog(content) == []


def test_parse_gradle_catalog_without_libraries():
    content = """
[versions]
example = "1.0"
"""

    assert parse_gradle_catalog(content) == []


def test_parse_gradle_catalog_ignores_dynamic_versions():
    content = """
[libraries]
example = { module = "org.example:library", version = "1.+" }
"""

    assert parse_gradle_catalog(content) == []


def test_parse_gradle_catalog_invalid_toml():
    with pytest.raises(ValueError):
        parse_gradle_catalog("[invalid")