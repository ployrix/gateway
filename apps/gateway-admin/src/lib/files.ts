/** The text of the file that was just chosen, or a message saying why it cannot be taken; null when none was. */
export async function chosenText(field: Pick<HTMLInputElement, 'files' | 'value'>, max: number): Promise<{ text: string } | string | null> {
  const file = field.files?.[0];
  // Emptied at once: while the field names a file, the browser says nothing when the same one is chosen again.
  field.value = '';
  if (!file) return null;
  if (file.size > max) return `${file.name} is larger than ${max / 1024} KiB.`;
  try {
    return { text: await file.text() };
  } catch {
    return `${file.name} cannot be read. Does your account on this computer have access to it?`;
  }
}
