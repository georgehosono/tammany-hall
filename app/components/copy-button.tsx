import { ClipboardCopy } from "lucide-react";
import { useState } from "react";

/** A small "copy to clipboard" icon button with brief "copied" feedback.
 * Shared by any page that displays a tracker/key/ciphertext value someone
 * would want to copy verbatim. */
export function CopyButton({
	value,
	title = "Copy",
}: {
	value: string;
	title?: string;
}) {
	const [copied, setCopied] = useState(false);
	const onClick = async () => {
		await navigator.clipboard.writeText(value);
		setCopied(true);
		setTimeout(() => setCopied(false), 1500);
	};
	return (
		<button
			type="button"
			onClick={onClick}
			title={title}
			className="ml-1 text-zinc-400 hover:text-zinc-700 dark:hover:text-zinc-200 transition-colors"
		>
			<ClipboardCopy className="w-3.5 h-3.5 inline" />
			{copied && (
				<span className="ml-1 text-xs text-green-600 dark:text-green-400">
					copied
				</span>
			)}
		</button>
	);
}
