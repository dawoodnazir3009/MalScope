rule MalScope_Harmless_Demo : fixture
{
    meta:
        description = "Identifies the bundled harmless MalScope test fixture"
    strings:
        $marker = "MalScope demo fixture"
        $url = "https://example.test/catalog"
    condition:
        all of them
}
