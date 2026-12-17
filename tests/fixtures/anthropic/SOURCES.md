# Where these fixtures come from

These are Anthropic's own documented examples, copied byte for byte. Nothing here was
recorded from a live API call, and nothing was made up. Tests that need placeholders in a
response edit copies of these in memory and say which strings they change.

Fetched on 2026-12-17.

| File | Source | Section |
| --- | --- | --- |
| `stream_basic_text.sse` | https://platform.claude.com/docs/en/build-with-claude/streaming | Full HTTP stream response, "Basic streaming request" |
| `stream_tool_use.sse` | same page | "Streaming request with tool use" |
| `stream_thinking.sse` | same page | "Streaming request with thinking" |
| `stream_web_search.sse` | same page | "Streaming request with web search tool use" |
| `stream_error_event.sse` | same page | "Error events" |
| `message_text.json` | https://platform.claude.com/docs/en/build-with-claude/working-with-messages | first "Output" example |

The web search example is shortened in the docs themselves: one `web_search_tool_result`
line ends in `...]}}` and a bare `...` line stands for the events it leaves out. Neither is
valid JSON. It is kept as published, because a proxy must pass lines it can't parse through
unchanged rather than drop them or fail.

Each `.sse` file ends with the blank line that closes its last event. `.gitattributes` keeps
these files with LF line endings on every OS, so a Windows checkout reads the same bytes.
