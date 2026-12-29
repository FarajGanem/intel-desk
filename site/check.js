// The rule of contains_quote() in src/intel_desk/evidence.py, for the browser.
{
  const SHORTEST = 12;
  const signs = { "’": "'", "‘": "'", "“": '"', "”": '"', "–": "-", "—": "-" };
  const plain = (text) =>
    text.replace(/[’‘“”–—]/g, (sign) => signs[sign]).toLowerCase().split(/\s+/).filter(Boolean).join(" ");
  const wantedPart = (quote) => plain(quote).replace(/^[ ."']+|[ ."']+$/g, "");

  const byId = (id) => document.getElementById(id);
  const source = byId("source");
  const quote = byId("quote");
  const text = source.textContent;

  const show = () => {
    const wanted = wantedPart(quote.value);
    const long = [...wanted].length >= SHORTEST;
    const at = plain(text).indexOf(wanted);
    const kept = long && at >= 0;

    source.textContent = text;
    if (kept) {
      // The source is already plain, so a position in it is a position in the text on the page.
      const mark = document.createElement("mark");
      mark.textContent = text.slice(at, at + wanted.length);
      source.replaceChildren(text.slice(0, at), mark, text.slice(at + wanted.length));
    }
    byId("result").className = kept ? "kept" : "dropped";
    byId("verdict").textContent = kept ? "Finding kept" : "Finding dropped";
    byId("why").textContent = kept
      ? "The quote is in the source, word for word."
      : long
        ? "The source does not contain this quote. The report leaves the finding out and counts it."
        : "A quote under 12 characters proves nothing.";
  };

  quote.addEventListener("input", show);
  for (const button of document.querySelectorAll("[data-quote]")) {
    button.addEventListener("click", () => {
      quote.value = button.dataset.quote;
      show();
    });
  }
  show();
}
