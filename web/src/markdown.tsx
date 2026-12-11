import { useMemo } from "react";
import { marked } from "marked";
import DOMPurify from "dompurify";

marked.setOptions({ gfm: true, breaks: true });

// While a message streams in, an unclosed ``` fence would swallow the rest of
// the chat into a code block. Close any dangling fence before rendering.
function closeDanglingFence(text: string): string {
  let fences = 0;
  for (const line of text.split("\n")) if (/^\s*```/.test(line)) fences++;
  return fences % 2 ? text + "\n```" : text;
}

export function Markdown({ text, streaming = false }: { text: string; streaming?: boolean }) {
  const html = useMemo(() => {
    const src = streaming ? closeDanglingFence(text) : text;
    return DOMPurify.sanitize(marked.parse(src, { async: false }), {
      FORBID_TAGS: ["style", "form", "input"],
    });
  }, [text, streaming]);
  return <div className={`md ${streaming ? "streaming" : ""}`} dangerouslySetInnerHTML={{ __html: html }} />;
}
