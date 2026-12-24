# Java test code coverage

**90.2% line coverage** — 29,689 covered / 32,924 total production Java lines.

Source: [5956c6eabe2159ee0f2169e671307d7b46580cc2](https://github.com/zwilcox/GhidraDwarfForge/commit/5956c6eabe2159ee0f2169e671307d7b46580cc2). [CI run and downloadable JaCoCo HTML report](https://github.com/zwilcox/GhidraDwarfForge/actions/runs/51498853912).

This measures Java code exercised by the instrumented `JavaExec` tests in the Linux extension-build job. All compiled `src/main/java` classes are in the denominator, including unexecuted classes. It is separate from exported source/type/variable evidence coverage.

Native C, Python/shell tests, Ghidra scripts and external libraries are outside this metric. Independently launched headless, native-Java and Windows integration JVMs have separate reports in the CI artifacts named `integration-java-coverage-*`; their results are not added to this badge. All production Java entry points remain in this report's denominator, including those exercised only by integration tests. JaCoCo applies its standard generated-bytecode filters. The published report branch holds the last fully validated main result; artifacts from other runs are provisional measurements.

JaCoCo 0.8.16; XML SHA-256: `5ec695d64311d3179b97cd52fdcf109fa43f868fe2a90fecb1eddcd75146ace7`.

## Measured source files

| Source | Covered | Missed | Line coverage |
| --- | ---: | ---: | ---: |
| [ghidradwarfforge/AddressNormalizer.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/AddressNormalizer.java) | 12 | 0 | 100.0% |
| [ghidradwarfforge/CallMemoryEffects.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/CallMemoryEffects.java) | 138 | 1 | 99.3% |
| [ghidradwarfforge/CompositeLocalLifetime.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/CompositeLocalLifetime.java) | 55 | 8 | 87.3% |
| [ghidradwarfforge/CompositeValueFlow.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/CompositeValueFlow.java) | 87 | 0 | 100.0% |
| [ghidradwarfforge/DirectLeafCalls.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/DirectLeafCalls.java) | 251 | 1 | 99.6% |
| [ghidradwarfforge/ExporterPreflight.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/ExporterPreflight.java) | 10 | 30 | 25.0% |
| [ghidradwarfforge/GhidraAllocationDecompiler.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/GhidraAllocationDecompiler.java) | 117 | 34 | 77.5% |
| [ghidradwarfforge/GhidraAnnotationInventory.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/GhidraAnnotationInventory.java) | 0 | 110 | 0.0% |
| [ghidradwarfforge/GhidraArm32FunctionModes.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/GhidraArm32FunctionModes.java) | 168 | 0 | 100.0% |
| [ghidradwarfforge/GhidraArm32Mode.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/GhidraArm32Mode.java) | 9 | 1 | 90.0% |
| [ghidradwarfforge/GhidraArm32SectionModes.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/GhidraArm32SectionModes.java) | 103 | 2 | 98.1% |
| [ghidradwarfforge/GhidraCallParameters.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/GhidraCallParameters.java) | 144 | 1 | 99.3% |
| [ghidradwarfforge/GhidraCallReturns.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/GhidraCallReturns.java) | 41 | 2 | 95.3% |
| [ghidradwarfforge/GhidraClassBindings.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/GhidraClassBindings.java) | 77 | 3 | 96.3% |
| [ghidradwarfforge/GhidraClassScopes.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/GhidraClassScopes.java) | 127 | 8 | 94.1% |
| [ghidradwarfforge/GhidraCompilerCallPolicy.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/GhidraCompilerCallPolicy.java) | 13 | 4 | 76.5% |
| [ghidradwarfforge/GhidraCortexM3Profile.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/GhidraCortexM3Profile.java) | 24 | 0 | 100.0% |
| [ghidradwarfforge/GhidraCortexMCode.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/GhidraCortexMCode.java) | 24 | 4 | 85.7% |
| [ghidradwarfforge/GhidraCustomCallStorage.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/GhidraCustomCallStorage.java) | 43 | 5 | 89.6% |
| [ghidradwarfforge/GhidraCxxProfile.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/GhidraCxxProfile.java) | 159 | 1 | 99.4% |
| [ghidradwarfforge/GhidraDataTypes.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/GhidraDataTypes.java) | 162 | 3 | 98.2% |
| [ghidradwarfforge/GhidraDeclarationBindings.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/GhidraDeclarationBindings.java) | 65 | 1 | 98.5% |
| [ghidradwarfforge/GhidraDecompilerPool.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/GhidraDecompilerPool.java) | 135 | 24 | 84.9% |
| [ghidradwarfforge/GhidraEncoderTree.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/GhidraEncoderTree.java) | 72 | 2 | 97.3% |
| [ghidradwarfforge/GhidraEquateEvidence.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/GhidraEquateEvidence.java) | 0 | 122 | 0.0% |
| [ghidradwarfforge/GhidraEquateNames.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/GhidraEquateNames.java) | 0 | 25 | 0.0% |
| [ghidradwarfforge/GhidraEquateSource.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/GhidraEquateSource.java) | 0 | 52 | 0.0% |
| [ghidradwarfforge/GhidraExportCommand.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/GhidraExportCommand.java) | 50 | 450 | 10.0% |
| [ghidradwarfforge/GhidraExportConsistency.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/GhidraExportConsistency.java) | 71 | 6 | 92.2% |
| [ghidradwarfforge/GhidraFunctionAliases.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/GhidraFunctionAliases.java) | 112 | 4 | 96.6% |
| [ghidradwarfforge/GhidraFunctionRelations.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/GhidraFunctionRelations.java) | 37 | 7 | 84.1% |
| [ghidradwarfforge/GhidraFunctionSymbols.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/GhidraFunctionSymbols.java) | 130 | 2 | 98.5% |
| [ghidradwarfforge/GhidraImageBase.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/GhidraImageBase.java) | 9 | 0 | 100.0% |
| [ghidradwarfforge/GhidraInheritanceBindings.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/GhidraInheritanceBindings.java) | 239 | 4 | 98.4% |
| [ghidradwarfforge/GhidraInstructionContext.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/GhidraInstructionContext.java) | 0 | 184 | 0.0% |
| [ghidradwarfforge/GhidraInstructionEvidence.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/GhidraInstructionEvidence.java) | 63 | 8 | 88.7% |
| [ghidradwarfforge/GhidraLexicalScopes.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/GhidraLexicalScopes.java) | 247 | 9 | 96.5% |
| [ghidradwarfforge/GhidraListingAnnotationSource.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/GhidraListingAnnotationSource.java) | 0 | 68 | 0.0% |
| [ghidradwarfforge/GhidraLocalMappings.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/GhidraLocalMappings.java) | 140 | 9 | 94.0% |
| [ghidradwarfforge/GhidraMmioProfile.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/GhidraMmioProfile.java) | 90 | 2 | 97.8% |
| [ghidradwarfforge/GhidraParameterAllocation.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/GhidraParameterAllocation.java) | 19 | 1 | 95.0% |
| [ghidradwarfforge/GhidraPeSymbols.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/GhidraPeSymbols.java) | 0 | 62 | 0.0% |
| [ghidradwarfforge/GhidraProjectOutputProtection.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/GhidraProjectOutputProtection.java) | 31 | 0 | 100.0% |
| [ghidradwarfforge/GhidraRegisterStorage.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/GhidraRegisterStorage.java) | 59 | 1 | 98.3% |
| [ghidradwarfforge/GhidraSourceContext.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/GhidraSourceContext.java) | 0 | 181 | 0.0% |
| [ghidradwarfforge/GhidraStaticBindings.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/GhidraStaticBindings.java) | 137 | 6 | 95.8% |
| [ghidradwarfforge/GhidraStaticRecovery.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/GhidraStaticRecovery.java) | 60 | 30 | 66.7% |
| [ghidradwarfforge/GhidraSyntheticSource.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/GhidraSyntheticSource.java) | 132 | 30 | 81.5% |
| [ghidradwarfforge/GhidraTargetAgreement.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/GhidraTargetAgreement.java) | 26 | 0 | 100.0% |
| [ghidradwarfforge/GhidraTypeGraph.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/GhidraTypeGraph.java) | 509 | 14 | 97.3% |
| [ghidradwarfforge/GhidraVariableStorage.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/GhidraVariableStorage.java) | 115 | 4 | 96.6% |
| [ghidradwarfforge/GhidraVtableBindings.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/GhidraVtableBindings.java) | 235 | 4 | 98.3% |
| [ghidradwarfforge/InstructionEffects.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/InstructionEffects.java) | 99 | 0 | 100.0% |
| [ghidradwarfforge/IntraInstructionFlow.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/IntraInstructionFlow.java) | 39 | 0 | 100.0% |
| [ghidradwarfforge/LocalLifetimeProofs.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/LocalLifetimeProofs.java) | 7 | 0 | 100.0% |
| [ghidradwarfforge/LocalPrefixes.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/LocalPrefixes.java) | 94 | 4 | 95.9% |
| [ghidradwarfforge/MergedLocalLifetime.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/MergedLocalLifetime.java) | 170 | 0 | 100.0% |
| [ghidradwarfforge/ParameterPrefixes.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/ParameterPrefixes.java) | 227 | 15 | 93.8% |
| [ghidradwarfforge/RegisterByteSlice.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/RegisterByteSlice.java) | 49 | 0 | 100.0% |
| [ghidradwarfforge/RegisterCopyLifetime.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/RegisterCopyLifetime.java) | 138 | 2 | 98.6% |
| [ghidradwarfforge/RegisterDefinitionFlow.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/RegisterDefinitionFlow.java) | 170 | 2 | 98.8% |
| [ghidradwarfforge/RegisterPrefixEnds.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/RegisterPrefixEnds.java) | 138 | 0 | 100.0% |
| [ghidradwarfforge/RegisterStability.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/RegisterStability.java) | 127 | 2 | 98.4% |
| [ghidradwarfforge/SavedEvidenceFormat.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/SavedEvidenceFormat.java) | 11 | 0 | 100.0% |
| [ghidradwarfforge/StackLocalLifetime.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/StackLocalLifetime.java) | 50 | 0 | 100.0% |
| [ghidradwarfforge/StackSpillLifetime.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/StackSpillLifetime.java) | 129 | 2 | 98.5% |
| [ghidradwarfforge/StackValueFlow.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/StackValueFlow.java) | 558 | 7 | 98.8% |
| [ghidradwarfforge/TruncatedStackDepth.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/TruncatedStackDepth.java) | 78 | 0 | 100.0% |
| [ghidradwarfforge/UnsignedAddress.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/UnsignedAddress.java) | 34 | 0 | 100.0% |
| [ghidradwarfforge/annotations/EquateCatalog.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/annotations/EquateCatalog.java) | 0 | 106 | 0.0% |
| [ghidradwarfforge/annotations/SyntheticConstant.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/annotations/SyntheticConstant.java) | 0 | 9 | 0.0% |
| [ghidradwarfforge/annotations/SyntheticConstants.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/annotations/SyntheticConstants.java) | 4 | 0 | 100.0% |
| [ghidradwarfforge/calls/CallSitePlan.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/calls/CallSitePlan.java) | 60 | 0 | 100.0% |
| [ghidradwarfforge/calls/CallValue.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/calls/CallValue.java) | 153 | 0 | 100.0% |
| [ghidradwarfforge/calls/GhidraBoundedSwitch.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/calls/GhidraBoundedSwitch.java) | 215 | 2 | 99.1% |
| [ghidradwarfforge/calls/GhidraCallArgumentFlow.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/calls/GhidraCallArgumentFlow.java) | 205 | 1 | 99.5% |
| [ghidradwarfforge/calls/GhidraCallSiteEvidence.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/calls/GhidraCallSiteEvidence.java) | 181 | 3 | 98.4% |
| [ghidradwarfforge/calls/GhidraCallSitePlan.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/calls/GhidraCallSitePlan.java) | 101 | 5 | 95.3% |
| [ghidradwarfforge/calls/GhidraTailStateProof.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/calls/GhidraTailStateProof.java) | 171 | 1 | 99.4% |
| [ghidradwarfforge/coverage/DecodedInstructions.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/coverage/DecodedInstructions.java) | 15 | 3 | 83.3% |
| [ghidradwarfforge/coverage/ExportCoverage.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/coverage/ExportCoverage.java) | 70 | 4 | 94.6% |
| [ghidradwarfforge/coverage/ExportEmission.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/coverage/ExportEmission.java) | 37 | 3 | 92.5% |
| [ghidradwarfforge/coverage/LocationCoverage.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/coverage/LocationCoverage.java) | 76 | 2 | 97.4% |
| [ghidradwarfforge/coverage/SourceCoverage.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/coverage/SourceCoverage.java) | 5 | 0 | 100.0% |
| [ghidradwarfforge/coverage/SourceCoverageIndex.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/coverage/SourceCoverageIndex.java) | 78 | 4 | 95.1% |
| [ghidradwarfforge/coverage/SourceCoverageInventory.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/coverage/SourceCoverageInventory.java) | 105 | 3 | 97.2% |
| [ghidradwarfforge/coverage/TypeCoverage.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/coverage/TypeCoverage.java) | 6 | 0 | 100.0% |
| [ghidradwarfforge/coverage/TypeCoverageIndex.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/coverage/TypeCoverageIndex.java) | 133 | 0 | 100.0% |
| [ghidradwarfforge/coverage/TypeGraphEvidence.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/coverage/TypeGraphEvidence.java) | 59 | 4 | 93.7% |
| [ghidradwarfforge/coverage/VariableCoverageInventory.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/coverage/VariableCoverageInventory.java) | 169 | 4 | 97.7% |
| [ghidradwarfforge/coverage/VariableCoverageTotals.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/coverage/VariableCoverageTotals.java) | 39 | 2 | 95.1% |
| [ghidradwarfforge/dwarf/Dwarf5LineTable.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/dwarf/Dwarf5LineTable.java) | 157 | 0 | 100.0% |
| [ghidradwarfforge/dwarf/Dwarf5LocationLists.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/dwarf/Dwarf5LocationLists.java) | 105 | 4 | 96.3% |
| [ghidradwarfforge/dwarf/Dwarf5RangeLists.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/dwarf/Dwarf5RangeLists.java) | 92 | 2 | 97.9% |
| [ghidradwarfforge/dwarf/DwarfAddressRanges.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/dwarf/DwarfAddressRanges.java) | 34 | 1 | 97.1% |
| [ghidradwarfforge/dwarf/DwarfCompilationUnit.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/dwarf/DwarfCompilationUnit.java) | 120 | 7 | 94.5% |
| [ghidradwarfforge/dwarf/DwarfDebugFrame.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/dwarf/DwarfDebugFrame.java) | 186 | 1 | 99.5% |
| [ghidradwarfforge/dwarf/DwarfDeclarationIndex.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/dwarf/DwarfDeclarationIndex.java) | 60 | 0 | 100.0% |
| [ghidradwarfforge/dwarf/DwarfFunctionDies.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/dwarf/DwarfFunctionDies.java) | 39 | 80 | 32.8% |
| [ghidradwarfforge/dwarf/DwarfInheritanceExpression.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/dwarf/DwarfInheritanceExpression.java) | 18 | 0 | 100.0% |
| [ghidradwarfforge/dwarf/DwarfListBounds.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/dwarf/DwarfListBounds.java) | 50 | 0 | 100.0% |
| [ghidradwarfforge/dwarf/DwarfLocationExpression.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/dwarf/DwarfLocationExpression.java) | 84 | 1 | 98.8% |
| [ghidradwarfforge/dwarf/DwarfOutput.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/dwarf/DwarfOutput.java) | 33 | 2 | 94.3% |
| [ghidradwarfforge/dwarf/DwarfRegisterTable.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/dwarf/DwarfRegisterTable.java) | 120 | 1 | 99.2% |
| [ghidradwarfforge/dwarf/DwarfScopeDies.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/dwarf/DwarfScopeDies.java) | 30 | 110 | 21.4% |
| [ghidradwarfforge/dwarf/DwarfSidecarExporter.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/dwarf/DwarfSidecarExporter.java) | 143 | 51 | 73.7% |
| [ghidradwarfforge/dwarf/DwarfSymbolInventory.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/dwarf/DwarfSymbolInventory.java) | 28 | 3 | 90.3% |
| [ghidradwarfforge/dwarf/DwarfTypeDies.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/dwarf/DwarfTypeDies.java) | 82 | 91 | 47.4% |
| [ghidradwarfforge/dwarf/DwarfUnitProducer.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/dwarf/DwarfUnitProducer.java) | 130 | 52 | 71.4% |
| [ghidradwarfforge/dwarf/DwarfVariableLocations.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/dwarf/DwarfVariableLocations.java) | 22 | 7 | 75.9% |
| [ghidradwarfforge/dwarf/ExportResult.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/dwarf/ExportResult.java) | 4 | 1 | 80.0% |
| [ghidradwarfforge/dwarf/SyntheticSourceRelocation.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/dwarf/SyntheticSourceRelocation.java) | 190 | 2 | 99.0% |
| [ghidradwarfforge/elf/Arm32CallAbi.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/elf/Arm32CallAbi.java) | 102 | 1 | 99.0% |
| [ghidradwarfforge/elf/Arm32CallPolicy.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/elf/Arm32CallPolicy.java) | 127 | 0 | 100.0% |
| [ghidradwarfforge/elf/Arm32EndianProfile.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/elf/Arm32EndianProfile.java) | 12 | 0 | 100.0% |
| [ghidradwarfforge/elf/Arm32FunctionAliasSymbols.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/elf/Arm32FunctionAliasSymbols.java) | 166 | 2 | 98.8% |
| [ghidradwarfforge/elf/Arm32ModeSymbols.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/elf/Arm32ModeSymbols.java) | 239 | 0 | 100.0% |
| [ghidradwarfforge/elf/Arm32SectionModes.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/elf/Arm32SectionModes.java) | 130 | 3 | 97.7% |
| [ghidradwarfforge/elf/Arm32SymbolValues.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/elf/Arm32SymbolValues.java) | 4 | 0 | 100.0% |
| [ghidradwarfforge/elf/CallOriginSymbols.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/elf/CallOriginSymbols.java) | 81 | 5 | 94.2% |
| [ghidradwarfforge/elf/CallTypeAliases.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/elf/CallTypeAliases.java) | 12 | 0 | 100.0% |
| [ghidradwarfforge/elf/CortexM3Profile.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/elf/CortexM3Profile.java) | 20 | 0 | 100.0% |
| [ghidradwarfforge/elf/DebugSectionCompression.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/elf/DebugSectionCompression.java) | 72 | 1 | 98.6% |
| [ghidradwarfforge/elf/DwarfTarget.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/elf/DwarfTarget.java) | 89 | 4 | 95.7% |
| [ghidradwarfforge/elf/DynamicSymbolMirror.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/elf/DynamicSymbolMirror.java) | 222 | 0 | 100.0% |
| [ghidradwarfforge/elf/ElfCodeBytes.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/elf/ElfCodeBytes.java) | 93 | 1 | 98.9% |
| [ghidradwarfforge/elf/ElfDebugContributions.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/elf/ElfDebugContributions.java) | 67 | 4 | 94.4% |
| [ghidradwarfforge/elf/ElfDebugRelocations.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/elf/ElfDebugRelocations.java) | 168 | 4 | 97.7% |
| [ghidradwarfforge/elf/ElfExportOptions.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/elf/ElfExportOptions.java) | 6 | 0 | 100.0% |
| [ghidradwarfforge/elf/ElfFunctionAlias.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/elf/ElfFunctionAlias.java) | 32 | 1 | 97.0% |
| [ghidradwarfforge/elf/ElfFunctionModeCue.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/elf/ElfFunctionModeCue.java) | 6 | 0 | 100.0% |
| [ghidradwarfforge/elf/ElfImage.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/elf/ElfImage.java) | 302 | 14 | 95.6% |
| [ghidradwarfforge/elf/ElfLoadAllocations.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/elf/ElfLoadAllocations.java) | 103 | 0 | 100.0% |
| [ghidradwarfforge/elf/ElfLocalFunctionSymbol.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/elf/ElfLocalFunctionSymbol.java) | 6 | 0 | 100.0% |
| [ghidradwarfforge/elf/ElfLocalMappingSymbol.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/elf/ElfLocalMappingSymbol.java) | 7 | 0 | 100.0% |
| [ghidradwarfforge/elf/ElfLocalObjectSymbol.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/elf/ElfLocalObjectSymbol.java) | 6 | 0 | 100.0% |
| [ghidradwarfforge/elf/ElfLocalSymbol.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/elf/ElfLocalSymbol.java) | 0 | 0 | not applicable |
| [ghidradwarfforge/elf/ElfRangeDigest.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/elf/ElfRangeDigest.java) | 28 | 2 | 93.3% |
| [ghidradwarfforge/elf/ElfRegisterProfile.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/elf/ElfRegisterProfile.java) | 38 | 4 | 90.5% |
| [ghidradwarfforge/elf/ElfRelocatedPointers.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/elf/ElfRelocatedPointers.java) | 59 | 2 | 96.7% |
| [ghidradwarfforge/elf/ElfRelocationEffects.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/elf/ElfRelocationEffects.java) | 169 | 1 | 99.4% |
| [ghidradwarfforge/elf/ElfRuntimeRelocations.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/elf/ElfRuntimeRelocations.java) | 165 | 1 | 99.4% |
| [ghidradwarfforge/elf/ElfValidationSections.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/elf/ElfValidationSections.java) | 105 | 0 | 100.0% |
| [ghidradwarfforge/elf/EquateNameReservations.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/elf/EquateNameReservations.java) | 34 | 39 | 46.6% |
| [ghidradwarfforge/elf/FunctionAliasSymbols.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/elf/FunctionAliasSymbols.java) | 165 | 2 | 98.8% |
| [ghidradwarfforge/elf/GdbCompanion.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/elf/GdbCompanion.java) | 0 | 137 | 0.0% |
| [ghidradwarfforge/elf/MatchedElfAllocations.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/elf/MatchedElfAllocations.java) | 392 | 12 | 97.0% |
| [ghidradwarfforge/elf/MatchedElfPrefix.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/elf/MatchedElfPrefix.java) | 130 | 2 | 98.5% |
| [ghidradwarfforge/elf/MatchedElfSidecarWriter.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/elf/MatchedElfSidecarWriter.java) | 431 | 37 | 92.1% |
| [ghidradwarfforge/elf/MipsAbiFlags.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/elf/MipsAbiFlags.java) | 63 | 1 | 98.4% |
| [ghidradwarfforge/elf/MipsAggregateCallPolicy.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/elf/MipsAggregateCallPolicy.java) | 55 | 0 | 100.0% |
| [ghidradwarfforge/elf/MipsDynamicSymbols.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/elf/MipsDynamicSymbols.java) | 1 | 0 | 100.0% |
| [ghidradwarfforge/elf/MipsFloatingCallPolicy.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/elf/MipsFloatingCallPolicy.java) | 31 | 0 | 100.0% |
| [ghidradwarfforge/elf/MipsFunctionAliasSymbols.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/elf/MipsFunctionAliasSymbols.java) | 62 | 2 | 96.9% |
| [ghidradwarfforge/elf/MipsWideCallPolicy.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/elf/MipsWideCallPolicy.java) | 78 | 1 | 98.7% |
| [ghidradwarfforge/elf/OriginalFrameSources.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/elf/OriginalFrameSources.java) | 149 | 0 | 100.0% |
| [ghidradwarfforge/elf/OriginalSymbolTable.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/elf/OriginalSymbolTable.java) | 124 | 4 | 96.9% |
| [ghidradwarfforge/elf/OriginalUnwindCoverage.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/elf/OriginalUnwindCoverage.java) | 45 | 4 | 91.8% |
| [ghidradwarfforge/elf/RiscvDwarfDifferences.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/elf/RiscvDwarfDifferences.java) | 49 | 3 | 94.2% |
| [ghidradwarfforge/elf/SectionlessDynamicSymbols.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/elf/SectionlessDynamicSymbols.java) | 349 | 0 | 100.0% |
| [ghidradwarfforge/elf/SectionlessUnwind.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/elf/SectionlessUnwind.java) | 174 | 1 | 99.4% |
| [ghidradwarfforge/elf/SyntheticSourceSidecar.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/elf/SyntheticSourceSidecar.java) | 185 | 8 | 95.9% |
| [ghidradwarfforge/elf/VtableSymbols.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/elf/VtableSymbols.java) | 90 | 4 | 95.7% |
| [ghidradwarfforge/encoding/DwarfConstants.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/encoding/DwarfConstants.java) | 0 | 0 | not applicable |
| [ghidradwarfforge/encoding/Leb128.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/encoding/Leb128.java) | 13 | 0 | 100.0% |
| [ghidradwarfforge/export/ExportBackend.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/export/ExportBackend.java) | 2 | 0 | 100.0% |
| [ghidradwarfforge/export/ExportControl.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/export/ExportControl.java) | 7 | 0 | 100.0% |
| [ghidradwarfforge/export/ExportInventory.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/export/ExportInventory.java) | 15 | 0 | 100.0% |
| [ghidradwarfforge/export/ExportModel.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/export/ExportModel.java) | 23 | 1 | 95.8% |
| [ghidradwarfforge/export/ExportRequest.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/export/ExportRequest.java) | 13 | 0 | 100.0% |
| [ghidradwarfforge/export/FunctionFrameEvidence.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/export/FunctionFrameEvidence.java) | 7 | 0 | 100.0% |
| [ghidradwarfforge/firmware/FirmwareExportImage.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/firmware/FirmwareExportImage.java) | 152 | 10 | 93.8% |
| [ghidradwarfforge/firmware/FirmwareMemoryMap.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/firmware/FirmwareMemoryMap.java) | 76 | 0 | 100.0% |
| [ghidradwarfforge/firmware/FirmwareTarget.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/firmware/FirmwareTarget.java) | 73 | 0 | 100.0% |
| [ghidradwarfforge/firmware/GhidraFirmwareMemoryMap.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/firmware/GhidraFirmwareMemoryMap.java) | 98 | 1 | 99.0% |
| [ghidradwarfforge/firmware/GhidraFirmwareSession.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/firmware/GhidraFirmwareSession.java) | 0 | 117 | 0.0% |
| [ghidradwarfforge/formatters/FormatterPlan.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/formatters/FormatterPlan.java) | 72 | 7 | 91.1% |
| [ghidradwarfforge/locations/SuspendedCallerLocations.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/locations/SuspendedCallerLocations.java) | 69 | 0 | 100.0% |
| [ghidradwarfforge/locations/TargetRegisterMap.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/locations/TargetRegisterMap.java) | 57 | 0 | 100.0% |
| [ghidradwarfforge/locations/VariableStorageModel.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/locations/VariableStorageModel.java) | 100 | 0 | 100.0% |
| [ghidradwarfforge/model/FunctionRange.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/model/FunctionRange.java) | 5 | 0 | 100.0% |
| [ghidradwarfforge/model/FunctionSymbol.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/model/FunctionSymbol.java) | 44 | 0 | 100.0% |
| [ghidradwarfforge/nativeapi/DwarfConstants.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/nativeapi/DwarfConstants.java) | 0 | 0 | not applicable |
| [ghidradwarfforge/nativeapi/DwarfTarget.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/nativeapi/DwarfTarget.java) | 12 | 5 | 70.6% |
| [ghidradwarfforge/nativeapi/MinimalDwarfSidecarExporter.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/nativeapi/MinimalDwarfSidecarExporter.java) | 75 | 10 | 88.2% |
| [ghidradwarfforge/output/ArtifactPairPublisher.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/output/ArtifactPairPublisher.java) | 0 | 0 | not applicable |
| [ghidradwarfforge/output/CompanionArtifactPublisher.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/output/CompanionArtifactPublisher.java) | 253 | 16 | 94.1% |
| [ghidradwarfforge/output/CoverageComparison.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/output/CoverageComparison.java) | 123 | 1 | 99.2% |
| [ghidradwarfforge/output/CoverageComparisonPresentation.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/output/CoverageComparisonPresentation.java) | 32 | 0 | 100.0% |
| [ghidradwarfforge/output/CoveragePresentation.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/output/CoveragePresentation.java) | 87 | 7 | 92.6% |
| [ghidradwarfforge/output/CoverageReportClaims.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/output/CoverageReportClaims.java) | 513 | 3 | 99.4% |
| [ghidradwarfforge/output/CoverageReportGui.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/output/CoverageReportGui.java) | 0 | 152 | 0.0% |
| [ghidradwarfforge/output/CoverageReportJson.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/output/CoverageReportJson.java) | 325 | 7 | 97.9% |
| [ghidradwarfforge/output/CoverageReportTool.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/output/CoverageReportTool.java) | 100 | 4 | 96.2% |
| [ghidradwarfforge/output/CoverageTypeEvidence.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/output/CoverageTypeEvidence.java) | 62 | 13 | 82.7% |
| [ghidradwarfforge/output/CoverageVariableComparison.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/output/CoverageVariableComparison.java) | 118 | 1 | 99.2% |
| [ghidradwarfforge/output/CxxSelection.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/output/CxxSelection.java) | 119 | 1 | 99.2% |
| [ghidradwarfforge/output/EncodedPathArgument.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/output/EncodedPathArgument.java) | 22 | 0 | 100.0% |
| [ghidradwarfforge/output/ExportReport.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/output/ExportReport.java) | 318 | 2 | 99.4% |
| [ghidradwarfforge/output/ExportReportClaims.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/output/ExportReportClaims.java) | 251 | 3 | 98.8% |
| [ghidradwarfforge/output/FileDigests.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/output/FileDigests.java) | 49 | 4 | 92.5% |
| [ghidradwarfforge/output/FileSystemPaths.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/output/FileSystemPaths.java) | 20 | 3 | 87.0% |
| [ghidradwarfforge/output/FirmwareInputs.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/output/FirmwareInputs.java) | 37 | 0 | 100.0% |
| [ghidradwarfforge/output/FormatterSelection.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/output/FormatterSelection.java) | 31 | 0 | 100.0% |
| [ghidradwarfforge/output/HeadlessLogIdentity.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/output/HeadlessLogIdentity.java) | 10 | 7 | 58.8% |
| [ghidradwarfforge/output/LinuxAtomicRename.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/output/LinuxAtomicRename.java) | 32 | 13 | 71.1% |
| [ghidradwarfforge/output/MmioSelection.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/output/MmioSelection.java) | 76 | 0 | 100.0% |
| [ghidradwarfforge/output/OutputPathPolicy.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/output/OutputPathPolicy.java) | 42 | 0 | 100.0% |
| [ghidradwarfforge/output/PdbExportReport.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/output/PdbExportReport.java) | 288 | 1 | 99.7% |
| [ghidradwarfforge/output/PdbSourceCoverage.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/output/PdbSourceCoverage.java) | 37 | 0 | 100.0% |
| [ghidradwarfforge/output/PosixPublicationAccess.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/output/PosixPublicationAccess.java) | 67 | 4 | 94.4% |
| [ghidradwarfforge/output/PublicationExchange.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/output/PublicationExchange.java) | 39 | 2 | 95.1% |
| [ghidradwarfforge/output/PublicationJournal.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/output/PublicationJournal.java) | 105 | 2 | 98.1% |
| [ghidradwarfforge/output/PublicationRecovery.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/output/PublicationRecovery.java) | 239 | 12 | 95.2% |
| [ghidradwarfforge/output/RecoveryDirectories.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/output/RecoveryDirectories.java) | 33 | 8 | 80.5% |
| [ghidradwarfforge/output/ReleaseVersion.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/output/ReleaseVersion.java) | 22 | 2 | 91.7% |
| [ghidradwarfforge/output/ReportFileSave.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/output/ReportFileSave.java) | 14 | 0 | 100.0% |
| [ghidradwarfforge/output/ReportJsonReader.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/output/ReportJsonReader.java) | 140 | 4 | 97.2% |
| [ghidradwarfforge/output/ReportValueReader.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/output/ReportValueReader.java) | 88 | 1 | 98.9% |
| [ghidradwarfforge/output/SourceBundle.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/output/SourceBundle.java) | 187 | 2 | 98.9% |
| [ghidradwarfforge/output/SourceBundleFiles.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/output/SourceBundleFiles.java) | 113 | 1 | 99.1% |
| [ghidradwarfforge/output/SourceBundleStore.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/output/SourceBundleStore.java) | 121 | 3 | 97.6% |
| [ghidradwarfforge/output/UnwindEvidenceJson.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/output/UnwindEvidenceJson.java) | 194 | 1 | 99.5% |
| [ghidradwarfforge/output/WindowsRecoveryAccess.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/output/WindowsRecoveryAccess.java) | 0 | 71 | 0.0% |
| [ghidradwarfforge/pdb/CodeViewRegisters.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/pdb/CodeViewRegisters.java) | 139 | 0 | 100.0% |
| [ghidradwarfforge/pdb/DbiStream.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/pdb/DbiStream.java) | 79 | 0 | 100.0% |
| [ghidradwarfforge/pdb/FrameDataRecords.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/pdb/FrameDataRecords.java) | 83 | 0 | 100.0% |
| [ghidradwarfforge/pdb/GlobalSymbolHash.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/pdb/GlobalSymbolHash.java) | 76 | 0 | 100.0% |
| [ghidradwarfforge/pdb/LineRecords.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/pdb/LineRecords.java) | 89 | 0 | 100.0% |
| [ghidradwarfforge/pdb/LittleEndianOutput.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/pdb/LittleEndianOutput.java) | 11 | 0 | 100.0% |
| [ghidradwarfforge/pdb/LocalRecords.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/pdb/LocalRecords.java) | 168 | 0 | 100.0% |
| [ghidradwarfforge/pdb/MsfWriter.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/pdb/MsfWriter.java) | 56 | 0 | 100.0% |
| [ghidradwarfforge/pdb/NamedStreamMap.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/pdb/NamedStreamMap.java) | 52 | 0 | 100.0% |
| [ghidradwarfforge/pdb/PdbContent.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/pdb/PdbContent.java) | 219 | 3 | 98.6% |
| [ghidradwarfforge/pdb/PdbHash.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/pdb/PdbHash.java) | 24 | 0 | 100.0% |
| [ghidradwarfforge/pdb/PdbIdentity.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/pdb/PdbIdentity.java) | 18 | 0 | 100.0% |
| [ghidradwarfforge/pdb/PdbSection.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/pdb/PdbSection.java) | 16 | 0 | 100.0% |
| [ghidradwarfforge/pdb/PdbStreams.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/pdb/PdbStreams.java) | 10 | 0 | 100.0% |
| [ghidradwarfforge/pdb/PdbStringTable.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/pdb/PdbStringTable.java) | 34 | 0 | 100.0% |
| [ghidradwarfforge/pdb/PdbTypes.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/pdb/PdbTypes.java) | 222 | 1 | 99.6% |
| [ghidradwarfforge/pdb/PdbWriter.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/pdb/PdbWriter.java) | 101 | 0 | 100.0% |
| [ghidradwarfforge/pdb/PublicsStream.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/pdb/PublicsStream.java) | 12 | 0 | 100.0% |
| [ghidradwarfforge/pdb/SectionTable.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/pdb/SectionTable.java) | 35 | 0 | 100.0% |
| [ghidradwarfforge/pdb/SymbolRecords.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/pdb/SymbolRecords.java) | 56 | 0 | 100.0% |
| [ghidradwarfforge/pdb/TypeRecords.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/pdb/TypeRecords.java) | 96 | 1 | 99.0% |
| [ghidradwarfforge/pdb/TypeStream.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/pdb/TypeStream.java) | 58 | 2 | 96.7% |
| [ghidradwarfforge/pdb/TypeTable.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/pdb/TypeTable.java) | 292 | 0 | 100.0% |
| [ghidradwarfforge/pdbmodel/PdbClassLayouts.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/pdbmodel/PdbClassLayouts.java) | 67 | 0 | 100.0% |
| [ghidradwarfforge/pdbmodel/PdbMemberFunctions.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/pdbmodel/PdbMemberFunctions.java) | 76 | 0 | 100.0% |
| [ghidradwarfforge/pdbmodel/PdbTypeMapper.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/pdbmodel/PdbTypeMapper.java) | 114 | 0 | 100.0% |
| [ghidradwarfforge/pe/PdbBackend.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/pe/PdbBackend.java) | 49 | 5 | 90.7% |
| [ghidradwarfforge/pe/PdbLocalPlan.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/pe/PdbLocalPlan.java) | 64 | 0 | 100.0% |
| [ghidradwarfforge/pe/PdbLocationInventory.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/pe/PdbLocationInventory.java) | 24 | 0 | 100.0% |
| [ghidradwarfforge/pe/PdbOwnership.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/pe/PdbOwnership.java) | 79 | 0 | 100.0% |
| [ghidradwarfforge/pe/PdbOwnershipStream.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/pe/PdbOwnershipStream.java) | 104 | 1 | 99.0% |
| [ghidradwarfforge/pe/PdbProcedureScopes.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/pe/PdbProcedureScopes.java) | 81 | 0 | 100.0% |
| [ghidradwarfforge/pe/PdbStorageLowering.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/pe/PdbStorageLowering.java) | 81 | 1 | 98.8% |
| [ghidradwarfforge/pe/PdbSymbolPlan.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/pe/PdbSymbolPlan.java) | 215 | 17 | 92.7% |
| [ghidradwarfforge/pe/PdbVariableDeclarations.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/pe/PdbVariableDeclarations.java) | 158 | 0 | 100.0% |
| [ghidradwarfforge/pe/PeExportNames.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/pe/PeExportNames.java) | 29 | 0 | 100.0% |
| [ghidradwarfforge/pe/PeImage.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/pe/PeImage.java) | 189 | 0 | 100.0% |
| [ghidradwarfforge/pe/PeOutputName.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/pe/PeOutputName.java) | 19 | 6 | 76.0% |
| [ghidradwarfforge/pe/PeProcedureFrame.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/pe/PeProcedureFrame.java) | 4 | 0 | 100.0% |
| [ghidradwarfforge/pe/PeTarget.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/pe/PeTarget.java) | 14 | 0 | 100.0% |
| [ghidradwarfforge/pe/PeWriterContext.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/pe/PeWriterContext.java) | 51 | 1 | 98.1% |
| [ghidradwarfforge/performance/ExportPhase.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/performance/ExportPhase.java) | 14 | 0 | 100.0% |
| [ghidradwarfforge/source/AnnotatedSourceFile.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/source/AnnotatedSourceFile.java) | 141 | 0 | 100.0% |
| [ghidradwarfforge/source/AnnotationLimits.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/source/AnnotationLimits.java) | 0 | 15 | 0.0% |
| [ghidradwarfforge/source/AnnotationText.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/source/AnnotationText.java) | 48 | 0 | 100.0% |
| [ghidradwarfforge/source/FunctionStaticPolicy.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/source/FunctionStaticPolicy.java) | 19 | 0 | 100.0% |
| [ghidradwarfforge/source/InstructionLine.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/source/InstructionLine.java) | 53 | 2 | 96.4% |
| [ghidradwarfforge/source/SourceContextMode.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/source/SourceContextMode.java) | 0 | 14 | 0.0% |
| [ghidradwarfforge/source/SourcePartitionPlan.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/source/SourcePartitionPlan.java) | 103 | 3 | 97.2% |
| [ghidradwarfforge/source/SyntheticSourceFile.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/source/SyntheticSourceFile.java) | 193 | 4 | 98.0% |
| [ghidradwarfforge/targets/Aarch64ParameterAllocation.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/targets/Aarch64ParameterAllocation.java) | 75 | 7 | 91.5% |
| [ghidradwarfforge/targets/ArmCompositeParameterAllocation.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/targets/ArmCompositeParameterAllocation.java) | 87 | 3 | 96.7% |
| [ghidradwarfforge/targets/ArmHfaParameterAllocation.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/targets/ArmHfaParameterAllocation.java) | 93 | 2 | 97.9% |
| [ghidradwarfforge/targets/CxxAbiProfile.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/targets/CxxAbiProfile.java) | 26 | 0 | 100.0% |
| [ghidradwarfforge/targets/DwarfValidationProfile.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/targets/DwarfValidationProfile.java) | 56 | 0 | 100.0% |
| [ghidradwarfforge/targets/GhidraMsvcMethods.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/targets/GhidraMsvcMethods.java) | 33 | 1 | 97.1% |
| [ghidradwarfforge/targets/GhidraMsvcRtti.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/targets/GhidraMsvcRtti.java) | 42 | 44 | 48.8% |
| [ghidradwarfforge/targets/GhidraMsvcVfTables.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/targets/GhidraMsvcVfTables.java) | 8 | 59 | 11.9% |
| [ghidradwarfforge/targets/GhidraWindowsImageStores.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/targets/GhidraWindowsImageStores.java) | 86 | 2 | 97.7% |
| [ghidradwarfforge/targets/I386ParameterAllocation.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/targets/I386ParameterAllocation.java) | 96 | 9 | 91.4% |
| [ghidradwarfforge/targets/MipsReturnMode.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/targets/MipsReturnMode.java) | 15 | 0 | 100.0% |
| [ghidradwarfforge/targets/MipsWideParameterAllocation.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/targets/MipsWideParameterAllocation.java) | 141 | 5 | 96.6% |
| [ghidradwarfforge/targets/MsvcClassHierarchy.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/targets/MsvcClassHierarchy.java) | 40 | 0 | 100.0% |
| [ghidradwarfforge/targets/TargetParameterAllocation.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/targets/TargetParameterAllocation.java) | 14 | 1 | 93.3% |
| [ghidradwarfforge/targets/UnwindAbiProfile.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/targets/UnwindAbiProfile.java) | 117 | 1 | 99.2% |
| [ghidradwarfforge/targets/UnwindRelocationProfile.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/targets/UnwindRelocationProfile.java) | 33 | 0 | 100.0% |
| [ghidradwarfforge/targets/UnwindSectionProfile.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/targets/UnwindSectionProfile.java) | 10 | 0 | 100.0% |
| [ghidradwarfforge/targets/WindowsAmd64Frames.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/targets/WindowsAmd64Frames.java) | 75 | 11 | 87.2% |
| [ghidradwarfforge/targets/WindowsAmd64UnwindInfo.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/targets/WindowsAmd64UnwindInfo.java) | 54 | 0 | 100.0% |
| [ghidradwarfforge/targets/WindowsI386Capture.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/targets/WindowsI386Capture.java) | 85 | 5 | 94.4% |
| [ghidradwarfforge/targets/WindowsI386FrameRows.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/targets/WindowsI386FrameRows.java) | 81 | 0 | 100.0% |
| [ghidradwarfforge/targets/WindowsI386Frames.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/targets/WindowsI386Frames.java) | 70 | 6 | 92.1% |
| [ghidradwarfforge/targets/WindowsI386Input.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/targets/WindowsI386Input.java) | 52 | 0 | 100.0% |
| [ghidradwarfforge/targets/WindowsI386StackFrames.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/targets/WindowsI386StackFrames.java) | 20 | 0 | 100.0% |
| [ghidradwarfforge/targets/WindowsImageStores.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/targets/WindowsImageStores.java) | 30 | 0 | 100.0% |
| [ghidradwarfforge/targets/WindowsX64CallingConvention.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/targets/WindowsX64CallingConvention.java) | 91 | 2 | 97.8% |
| [ghidradwarfforge/types/ClassScopeModel.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/types/ClassScopeModel.java) | 134 | 1 | 99.3% |
| [ghidradwarfforge/types/ClassScopeNames.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/types/ClassScopeNames.java) | 59 | 0 | 100.0% |
| [ghidradwarfforge/types/DebuggerCallRestrictions.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/types/DebuggerCallRestrictions.java) | 58 | 0 | 100.0% |
| [ghidradwarfforge/types/FunctionRelations.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/types/FunctionRelations.java) | 44 | 0 | 100.0% |
| [ghidradwarfforge/types/GlobalScopeNames.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/types/GlobalScopeNames.java) | 36 | 0 | 100.0% |
| [ghidradwarfforge/types/InheritanceModel.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/types/InheritanceModel.java) | 95 | 0 | 100.0% |
| [ghidradwarfforge/types/LexicalScopeModel.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/types/LexicalScopeModel.java) | 88 | 0 | 100.0% |
| [ghidradwarfforge/types/ProgramTypeModel.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/types/ProgramTypeModel.java) | 228 | 0 | 100.0% |
| [ghidradwarfforge/types/TypeGraph.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/types/TypeGraph.java) | 160 | 0 | 100.0% |
| [ghidradwarfforge/types/VtableEvidence.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/types/VtableEvidence.java) | 11 | 0 | 100.0% |
| [ghidradwarfforge/unwind/CallFramePlan.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/unwind/CallFramePlan.java) | 67 | 0 | 100.0% |
| [ghidradwarfforge/unwind/GhidraUnwindCalls.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/unwind/GhidraUnwindCalls.java) | 84 | 2 | 97.7% |
| [ghidradwarfforge/unwind/GhidraUnwindFrames.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/unwind/GhidraUnwindFrames.java) | 62 | 3 | 95.4% |
| [ghidradwarfforge/unwind/GhidraUnwindInstructions.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/unwind/GhidraUnwindInstructions.java) | 183 | 8 | 95.8% |
| [ghidradwarfforge/unwind/GhidraUnwindRecovery.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/unwind/GhidraUnwindRecovery.java) | 76 | 4 | 95.0% |
| [ghidradwarfforge/unwind/OriginalFrameRanges.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/unwind/OriginalFrameRanges.java) | 183 | 3 | 98.4% |
| [ghidradwarfforge/unwind/UnwindCalls.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/unwind/UnwindCalls.java) | 133 | 2 | 98.5% |
| [ghidradwarfforge/unwind/UnwindFlow.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/unwind/UnwindFlow.java) | 211 | 4 | 98.1% |
| [ghidradwarfforge/unwind/UnwindFrameRows.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/unwind/UnwindFrameRows.java) | 84 | 0 | 100.0% |
| [ghidradwarfforge/unwind/UnwindOptions.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/unwind/UnwindOptions.java) | 74 | 2 | 97.4% |
| [ghidradwarfforge/unwind/UnwindStackSeparation.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/unwind/UnwindStackSeparation.java) | 87 | 1 | 98.9% |
| [ghidradwarfforge/validation/DwarfAbbreviations.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/validation/DwarfAbbreviations.java) | 30 | 0 | 100.0% |
| [ghidradwarfforge/validation/DwarfAddressSpace.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/validation/DwarfAddressSpace.java) | 55 | 0 | 100.0% |
| [ghidradwarfforge/validation/DwarfAranges.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/validation/DwarfAranges.java) | 22 | 0 | 100.0% |
| [ghidradwarfforge/validation/DwarfAttributeChecks.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/validation/DwarfAttributeChecks.java) | 17 | 1 | 94.4% |
| [ghidradwarfforge/validation/DwarfBudget.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/validation/DwarfBudget.java) | 12 | 0 | 100.0% |
| [ghidradwarfforge/validation/DwarfCodeAddress.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/validation/DwarfCodeAddress.java) | 5 | 1 | 83.3% |
| [ghidradwarfforge/validation/DwarfDieReader.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/validation/DwarfDieReader.java) | 36 | 2 | 94.7% |
| [ghidradwarfforge/validation/DwarfExpressions.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/validation/DwarfExpressions.java) | 76 | 3 | 96.2% |
| [ghidradwarfforge/validation/DwarfFrameInstructions.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/validation/DwarfFrameInstructions.java) | 75 | 3 | 96.2% |
| [ghidradwarfforge/validation/DwarfFrames.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/validation/DwarfFrames.java) | 203 | 2 | 99.0% |
| [ghidradwarfforge/validation/DwarfIndexedTables.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/validation/DwarfIndexedTables.java) | 44 | 0 | 100.0% |
| [ghidradwarfforge/validation/DwarfInput.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/validation/DwarfInput.java) | 84 | 1 | 98.8% |
| [ghidradwarfforge/validation/DwarfLineProgram.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/validation/DwarfLineProgram.java) | 176 | 0 | 100.0% |
| [ghidradwarfforge/validation/DwarfLists.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/validation/DwarfLists.java) | 99 | 2 | 98.0% |
| [ghidradwarfforge/validation/DwarfReferences.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/validation/DwarfReferences.java) | 86 | 7 | 92.5% |
| [ghidradwarfforge/validation/DwarfUnitHeader.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/validation/DwarfUnitHeader.java) | 24 | 0 | 100.0% |
| [ghidradwarfforge/validation/DwarfUnits.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/validation/DwarfUnits.java) | 202 | 1 | 99.5% |
| [ghidradwarfforge/validation/DwarfValue.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/validation/DwarfValue.java) | 38 | 1 | 97.4% |
| [ghidradwarfforge/validation/StrictDwarfChecker.java](https://github.com/zwilcox/GhidraDwarfForge/blob/5956c6eabe2159ee0f2169e671307d7b46580cc2/src/main/java/ghidradwarfforge/validation/StrictDwarfChecker.java) | 46 | 2 | 95.8% |

## Instrumented test tasks

- `aarch64AbiSelectionSmoke`
- `aarch64ParameterAllocationSmoke`
- `addressNormalizerSmoke`
- `allocationDecompilerSmoke`
- `annotatedSourceSmoke`
- `annotationTextSmoke`
- `arm32CallPolicySmoke`
- `arm32FunctionAliasSymbolsSmoke`
- `arm32ModeSymbolsSmoke`
- `arm32SectionModesSmoke`
- `armCompositeParameterAllocationSmoke`
- `armHfaParameterAllocationSmoke`
- `artifactPairPublisherSmoke`
- `boundedSwitchProofSmoke`
- `callArgumentFlowSmoke`
- `callEntryContractSmoke`
- `callFrameEncoderSmoke`
- `callMemoryEffectsSmoke`
- `callOriginSymbolsSmoke`
- `callSiteEvidenceSmoke`
- `callSitePlanSmoke`
- `callValueSmoke`
- `callingConventionPolicySmoke`
- `classBindingEvidenceSmoke`
- `classScopeExtractionSmoke`
- `classScopeModelSmoke`
- `classScopeNamesSmoke`
- `classScopeSmoke`
- `companionArtifactPublisherSmoke`
- `companionPublicationFailureSmoke`
- `compilerCallPolicySmoke`
- `compositeRegisterPrefixSmoke`
- `compositeValueFlowSmoke`
- `cortexM3ProfileSmoke`
- `coverageComparisonPresentationSmoke`
- `coverageComparisonSmoke`
- `coveragePresentationSmoke`
- `coverageReportClaimsSmoke`
- `coverageReportJsonSmoke`
- `coverageTypeEvidenceSmoke`
- `coverageVariableComparisonSmoke`
- `curatedThunkSmoke`
- `customCallStorageSmoke`
- `cxxProfileSmoke`
- `debugCompressionSmoke`
- `declarationBindingEvidenceSmoke`
- `decompilerSharedReadsSmoke`
- `defaultTypeIdentitySmoke`
- `definedRegisterLocalSmoke`
- `delayedReturnPrefixSmoke`
- `directLeafCallSmoke`
- `dwarfAddressRangesSmoke`
- `dwarfCompilationUnitSmoke`
- `dwarfFrameMemorySmoke`
- `dwarfRangeListsSmoke`
- `dwarfTargetSmoke`
- `dynamicCompositeOrderSmoke`
- `dynamicParameterStorageSmoke`
- `dynamicSymbolMirrorSmoke`
- `elfCodeBytesSmoke`
- `elfCopyCancellationSmoke`
- `elfImageReaderSmoke`
- `elfRelocatedPointersSmoke`
- `elfRelocationEffectsSmoke`
- `elfRuntimeRelocationsSmoke`
- `existingDebugSidecarSmoke`
- `exportArtifactHashBindingSmoke`
- `exportConsistencySmoke`
- `exportCoverageSmoke`
- `exportPhaseSmoke`
- `exportReportClaimsSmoke`
- `exportReportCoverageSmoke`
- `exportReportDetailsSmoke`
- `exportReportSmoke`
- `extendedSectionNumberingSmoke`
- `externalFunctionInventorySmoke`
- `fileDigestsSmoke`
- `firmwareInputsSmoke`
- `firmwareMemoryMapSmoke`
- `floatingTypeLayoutSmoke`
- `formalFunctionReturnSmoke`
- `formatterPlanSmoke`
- `functionAliasSymbolsSmoke`
- `functionEntrySmoke`
- `functionPointerCallPolicySmoke`
- `functionRelationExtractionSmoke`
- `functionRelationsSmoke`
- `ghidraArm32FunctionModesSmoke`
- `ghidraArm32SectionModesSmoke`
- `ghidraArmBe8ProfileSmoke`
- `ghidraCortexM3ProfileSmoke`
- `ghidraCortexMCodeSmoke`
- `ghidraFirmwareMemoryMapSmoke`
- `ghidraFunctionAliasesSmoke`
- `ghidraImageBaseSmoke`
- `ghidraInstructionEvidenceSmoke`
- `ghidraMmioEvidenceSmoke`
- `ghidraTargetAgreementSmoke`
- `ghidraUnwindCallsSmoke`
- `ghidraUnwindInstructionsSmoke`
- `ghidraVariableIdentitySmoke`
- `globalScopeNamesSmoke`
- `i386AbiSelectionSmoke`
- `i386ParameterAllocationSmoke`
- `i386WindowsFrameAdmissionSmoke`
- `indirectParameterStorageSmoke`
- `inheritanceBindingEvidenceSmoke`
- `inheritanceModelSmoke`
- `inspectedCallsSmoke`
- `intraInstructionFlowSmoke`
- `laterRegisterLocalSmoke`
- `lexicalScopeEvidenceSmoke`
- `lexicalScopeModelSmoke`
- `lexicalScopeSmoke`
- `localCallLifetimeSmoke`
- `localDefinitionFlowSmoke`
- `localMappingsSmoke`
- `localSymbolMergeSmoke`
- `locationCoverageSmoke`
- `locationEmissionPlanSmoke`
- `matchedElfAllocationsSmoke`
- `matchedElfPrefixSmoke`
- `mergedLocalLifetimeSmoke`
- `minimalDwarfSidecarSmoke`
- `mipsAbiFlagsSmoke`
- `mipsAggregateCallPolicySmoke`
- `mipsFloatingCallPolicySmoke`
- `mipsFp32PairSmoke`
- `mipsFunctionAliasSymbolsSmoke`
- `mipsN32ParameterAllocationSmoke`
- `mipsWideCallPolicySmoke`
- `mixedParameterPrefixSmoke`
- `mutableStackMappingsSmoke`
- `objectParameterSmoke`
- `opaqueRegisterEffectsSmoke`
- `originalFrameRangesSmoke`
- `originalFrameSourcesSmoke`
- `outputPathPolicySmoke`
- `outsideBodyFlowSmoke`
- `parallelDecompilationSmoke`
- `pathTraversalSmoke`
- `portableJUnitTests`
- `projectOutputProtectionSmoke`
- `qualifiedFunctionNameSmoke`
- `recoveredParameterSmoke`
- `recoveredReturnSmoke`
- `registerAliasSmoke`
- `registerBodyCoverageSmoke`
- `registerByteSliceFlowSmoke`
- `registerCopyChainSmoke`
- `registerCopySmoke`
- `registerPrefixSmoke`
- `secondRegisterCopySmoke`
- `sectionlessDynamicSymbolsSmoke`
- `sectionlessUnwindSmoke`
- `sourceBundleFilesSmoke`
- `sourceBundleSmoke`
- `sourceBundleStoreSmoke`
- `sourceCoverageInventorySmoke`
- `sourceCoverageSmoke`
- `sourcePartitionSmoke`
- `sourceRelocationBoundarySmoke`
- `stackControlFlowSmoke`
- `stackFirstUseSmoke`
- `stackLocalIdentitySmoke`
- `stackLocalLifetimeSmoke`
- `stackSpillSmoke`
- `stackValueFlowSmoke`
- `staticBindingEvidenceSmoke`
- `staticRecoverySmoke`
- `staticScopeExtractionSmoke`
- `strictDwarfReaderSmoke`
- `syntheticSourceSmoke`
- `tailStateProofSmoke`
- `terminalStackValueSmoke`
- `truncatedSpaceStoreSmoke`
- `truncatedStackDepthSmoke`
- `typeCoverageSmoke`
- `typeGraphEvidenceSmoke`
- `typeGraphSmoke`
- `unwindAbiProfileSmoke`
- `unwindCallsSmoke`
- `unwindEvidenceJsonSmoke`
- `unwindFlowSmoke`
- `unwindFrameRowsSmoke`
- `unwindStackSeparationSmoke`
- `upperAliasValueFlowSmoke`
- `variableCoverageInventorySmoke`
- `variableStorageSmoke`
- `vtableBindingEvidenceSmoke`
- `vtableSymbolsSmoke`
- `windowsArm64ParameterSmoke`
- `windowsClassEvidenceSmoke`
- `windowsX64AllocationSmoke`
