/* Native library of the fixture's ABI split. Nothing loads or parses it; only its path under lib/<abi>/ matters. */
int maestroid_fixture_version(void) {
    return 1;
}
