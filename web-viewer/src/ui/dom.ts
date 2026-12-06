export type Child = HTMLElement | Text | string | null | undefined | false;

export function el<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  attrs?: Record<string, string | boolean | undefined>,
  ...children: Child[]
): HTMLElementTagNameMap[K] {
  const node = document.createElement(tag);
  if (attrs !== undefined) {
    for (const [key, value] of Object.entries(attrs)) {
      if (value === undefined || value === false) {
        continue;
      }
      if (value === true) {
        node.setAttribute(key, "");
      } else {
        node.setAttribute(key, value);
      }
    }
  }
  appendChildren(node, children);
  return node;
}

export function appendChildren(parent: HTMLElement, children: readonly Child[]): void {
  for (const child of children) {
    if (child === null || child === undefined || child === false) {
      continue;
    }
    if (typeof child === "string") {
      parent.appendChild(document.createTextNode(child));
    } else {
      parent.appendChild(child);
    }
  }
}

export function clearAndRender(container: HTMLElement, ...children: Child[]): void {
  container.replaceChildren();
  appendChildren(container, children);
}

export function shortHex(hex: string, prefixLen = 10, suffixLen = 6): string {
  if (hex.length <= prefixLen + suffixLen + 3) {
    return hex;
  }
  return `${hex.slice(0, prefixLen)}...${hex.slice(-suffixLen)}`;
}

export function formatTimestamp(value: number, seconds = false): string {
  const ms = seconds ? value * 1000 : value;
  const date = new Date(ms);
  if (Number.isNaN(date.getTime())) {
    return String(value);
  }
  return date.toISOString().replace("T", " ").slice(0, 16) + " UTC";
}
