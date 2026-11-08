# Markdown to Google Docs — what survives conversion

| Markdown | Result in Docs |
| --- | --- |
| `#` .. `######` headings | Heading 1 .. Heading 6 |
| Paragraphs, **bold**, *italic*, `code` | Kept |
| Bulleted and numbered lists, nested two levels | Kept |
| Links | Kept |
| Fenced code blocks | Monospace paragraphs (no syntax colour) |
| Pipe tables | Plain tables; column widths are not kept |
| Images by URL | Fetched by Google at conversion time |
| HTML embedded in Markdown | Usually dropped — write `.html` instead |

When the Doc must look exactly one way, author `.docx` and import that.
