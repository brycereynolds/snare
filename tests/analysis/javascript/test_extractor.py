"""
Tests for JavaScript extractor.
"""

import pytest

from snare.analysis.javascript.extractor import (
    ExtractedScript,
    ScriptInventory,
    ScriptSource,
    extract_scripts,
    extract_event_handlers,
    extract_javascript_urls,
    extract_data_attributes,
    get_script_statistics,
)
from bs4 import BeautifulSoup


class TestScriptExtraction:
    """Tests for script extraction from HTML."""

    @pytest.mark.asyncio
    async def test_extract_inline_script(self):
        """Test extraction of inline scripts."""
        html = """
        <html>
        <head>
            <script>console.log('hello');</script>
        </head>
        <body>
            <script>
                function test() {
                    return true;
                }
            </script>
        </body>
        </html>
        """
        inventory = await extract_scripts(html, "https://example.com", fetch_external=False)

        assert inventory.total_inline == 2
        assert len([s for s in inventory.scripts if s.source == ScriptSource.INLINE]) == 2

    @pytest.mark.asyncio
    async def test_extract_external_script_reference(self):
        """Test extraction of external script references."""
        html = """
        <html>
        <head>
            <script src="https://cdn.example.com/app.js"></script>
            <script src="/js/main.js"></script>
        </head>
        </html>
        """
        inventory = await extract_scripts(html, "https://example.com", fetch_external=False)

        assert inventory.total_external == 2
        external_scripts = [s for s in inventory.scripts if s.source == ScriptSource.EXTERNAL]
        assert len(external_scripts) == 2
        assert "cdn.example.com" in inventory.external_domains
        assert "example.com" in inventory.external_domains

    @pytest.mark.asyncio
    async def test_external_url_resolution(self):
        """Test that relative URLs are resolved correctly."""
        html = '<script src="/js/app.js"></script>'
        inventory = await extract_scripts(html, "https://example.com/page", fetch_external=False)

        external = [s for s in inventory.scripts if s.source == ScriptSource.EXTERNAL][0]
        assert external.url == "https://example.com/js/app.js"

    @pytest.mark.asyncio
    async def test_empty_html(self):
        """Test extraction from empty HTML."""
        inventory = await extract_scripts("", "https://example.com", fetch_external=False)

        assert len(inventory.scripts) == 0
        assert inventory.total_inline == 0
        assert inventory.total_external == 0

    @pytest.mark.asyncio
    async def test_no_scripts(self):
        """Test extraction from HTML without scripts."""
        html = "<html><body><p>No scripts here</p></body></html>"
        inventory = await extract_scripts(html, "https://example.com", fetch_external=False)

        assert len(inventory.scripts) == 0


class TestEventHandlerExtraction:
    """Tests for event handler extraction."""

    def test_onclick_handler(self):
        """Test extraction of onclick handlers."""
        html = '<button onclick="handleClick()">Click me</button>'
        soup = BeautifulSoup(html, "html.parser")
        handlers = extract_event_handlers(soup)

        assert len(handlers) == 1
        assert handlers[0].source == ScriptSource.EVENT_HANDLER
        assert "handleClick()" in handlers[0].content

    def test_multiple_handlers_same_element(self):
        """Test extraction of multiple handlers on same element."""
        html = '<div onclick="click()" onmouseover="hover()" onload="init()">Test</div>'
        soup = BeautifulSoup(html, "html.parser")
        handlers = extract_event_handlers(soup)

        assert len(handlers) == 3
        contents = [h.content for h in handlers]
        assert "click()" in contents
        assert "hover()" in contents
        assert "init()" in contents

    def test_handlers_across_elements(self):
        """Test extraction of handlers from multiple elements."""
        html = """
        <button onclick="submit()">Submit</button>
        <input onfocus="highlight()" onblur="unhighlight()">
        <form onsubmit="validate()">
        """
        soup = BeautifulSoup(html, "html.parser")
        handlers = extract_event_handlers(soup)

        assert len(handlers) == 4

    def test_empty_handler_ignored(self):
        """Test that empty handlers are ignored."""
        html = '<button onclick="">Empty</button><button onclick="   ">Whitespace</button>'
        soup = BeautifulSoup(html, "html.parser")
        handlers = extract_event_handlers(soup)

        assert len(handlers) == 0

    def test_handler_element_context(self):
        """Test that element context is captured."""
        html = '<button id="submitBtn" onclick="submit()">Submit</button>'
        soup = BeautifulSoup(html, "html.parser")
        handlers = extract_event_handlers(soup)

        assert len(handlers) == 1
        assert "button onclick" in handlers[0].element_context


class TestJavaScriptUrlExtraction:
    """Tests for javascript: URL extraction."""

    def test_javascript_href(self):
        """Test extraction of javascript: hrefs."""
        html = '<a href="javascript:void(0)">Link</a>'
        soup = BeautifulSoup(html, "html.parser")
        scripts = extract_javascript_urls(soup, "https://example.com")

        assert len(scripts) == 1
        assert scripts[0].source == ScriptSource.HREF_JS
        assert "void(0)" in scripts[0].content

    def test_javascript_href_complex(self):
        """Test extraction of complex javascript: hrefs."""
        html = '<a href="javascript:doSomething(1, 2, 3); return false;">Link</a>'
        soup = BeautifulSoup(html, "html.parser")
        scripts = extract_javascript_urls(soup, "https://example.com")

        assert len(scripts) == 1
        assert "doSomething(1, 2, 3)" in scripts[0].content

    def test_javascript_case_insensitive(self):
        """Test case-insensitive javascript: detection."""
        html = '<a href="JAVASCRIPT:alert(1)">Link</a>'
        soup = BeautifulSoup(html, "html.parser")
        scripts = extract_javascript_urls(soup, "https://example.com")

        assert len(scripts) == 1

    def test_regular_href_ignored(self):
        """Test that regular hrefs are not extracted."""
        html = '<a href="https://example.com">Normal link</a>'
        soup = BeautifulSoup(html, "html.parser")
        scripts = extract_javascript_urls(soup, "https://example.com")

        assert len(scripts) == 0


class TestDataAttributeExtraction:
    """Tests for data attribute extraction."""

    def test_data_with_function(self):
        """Test extraction of data attributes with functions."""
        html = '<div data-callback="function() { return true; }">Test</div>'
        soup = BeautifulSoup(html, "html.parser")
        scripts = extract_data_attributes(soup)

        assert len(scripts) == 1
        assert scripts[0].source == ScriptSource.DATA_ATTRIBUTE

    def test_data_with_arrow_function(self):
        """Test extraction of data attributes with arrow functions."""
        html = '<div data-handler="() => { console.log(1); }">Test</div>'
        soup = BeautifulSoup(html, "html.parser")
        scripts = extract_data_attributes(soup)

        assert len(scripts) == 1

    def test_data_with_eval(self):
        """Test extraction of data attributes with eval."""
        html = '<div data-code="eval(this.value)">Test</div>'
        soup = BeautifulSoup(html, "html.parser")
        scripts = extract_data_attributes(soup)

        assert len(scripts) == 1

    def test_regular_data_ignored(self):
        """Test that regular data attributes are ignored."""
        html = '<div data-id="123" data-name="test">Test</div>'
        soup = BeautifulSoup(html, "html.parser")
        scripts = extract_data_attributes(soup)

        assert len(scripts) == 0


class TestExtractedScript:
    """Tests for ExtractedScript dataclass."""

    def test_hash_calculated(self):
        """Test that hash is calculated automatically."""
        script = ExtractedScript(
            source=ScriptSource.INLINE,
            content="console.log('test');",
        )
        assert script.sha256
        assert len(script.sha256) == 64

    def test_size_calculated(self):
        """Test that size is calculated automatically."""
        content = "console.log('test');"
        script = ExtractedScript(
            source=ScriptSource.INLINE,
            content=content,
        )
        assert script.size_bytes == len(content.encode())

    def test_empty_content(self):
        """Test script with empty content."""
        script = ExtractedScript(
            source=ScriptSource.INLINE,
            content="",
        )
        assert script.sha256 == ""
        assert script.size_bytes == 0


class TestScriptStatistics:
    """Tests for script statistics."""

    @pytest.mark.asyncio
    async def test_statistics_calculation(self):
        """Test calculation of script statistics."""
        html = """
        <html>
        <head>
            <script>inline1();</script>
            <script src="https://cdn.example.com/lib.js"></script>
        </head>
        <body>
            <script>inline2();</script>
            <button onclick="handler()">Click</button>
        </body>
        </html>
        """
        inventory = await extract_scripts(html, "https://example.com", fetch_external=False)
        stats = get_script_statistics(inventory)

        assert stats["inline_scripts"] == 2
        assert stats["external_scripts"] == 1
        assert stats["event_handlers"] == 1
        assert stats["total_scripts"] >= 3  # May include handlers

    @pytest.mark.asyncio
    async def test_external_domains_tracked(self):
        """Test that external domains are tracked."""
        html = """
        <script src="https://cdn.example.com/a.js"></script>
        <script src="https://cdn.example.com/b.js"></script>
        <script src="https://analytics.example.org/track.js"></script>
        """
        inventory = await extract_scripts(html, "https://example.com", fetch_external=False)

        assert len(inventory.external_domains) == 2
        assert "cdn.example.com" in inventory.external_domains
        assert "analytics.example.org" in inventory.external_domains
