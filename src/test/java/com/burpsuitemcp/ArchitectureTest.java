package com.burpsuitemcp;

import com.tngtech.archunit.core.importer.ImportOption;
import com.tngtech.archunit.junit.AnalyzeClasses;
import com.tngtech.archunit.junit.ArchTest;
import com.tngtech.archunit.lang.ArchRule;

import static com.tngtech.archunit.lang.syntax.ArchRuleDefinition.noClasses;

@AnalyzeClasses(packages = "com.burpsuitemcp", importOptions = ImportOption.DoNotIncludeTests.class)
class ArchitectureTest {

    @ArchTest
    static final ArchRule MCP_DOES_NOT_DEPEND_ON_UI_OR_EXTENSION = noClasses()
            .that().resideInAPackage("..mcp..")
            .should().dependOnClassesThat().resideInAnyPackage("..ui..", "..extension..");

    @ArchTest
    static final ArchRule SERVER_DOES_NOT_DEPEND_ON_UI_OR_EXTENSION = noClasses()
            .that().resideInAPackage("..server..")
            .should().dependOnClassesThat().resideInAnyPackage("..ui..", "..extension..");

    @ArchTest
    static final ArchRule APPLICATION_ISOLATES_INFRASTRUCTURE = noClasses()
            .that().resideInAnyPackage("..application..", "..evidence..", "..port..")
            .should().dependOnClassesThat().resideInAnyPackage(
                    "..mcp..",
                    "..server..",
                    "..ui..",
                    "..extension..",
                    "..montoya..",
                    "burp.api.montoya..");

    @ArchTest
    static final ArchRule MONTOYA_ADAPTER_DOES_NOT_DEPEND_ON_TRANSPORT_OR_UI = noClasses()
            .that().resideInAPackage("..montoya..")
            .should().dependOnClassesThat().resideInAnyPackage(
                    "com.burpsuitemcp.mcp..",
                    "com.burpsuitemcp.server..",
                    "com.burpsuitemcp.ui..",
                    "com.burpsuitemcp.extension..");
}
