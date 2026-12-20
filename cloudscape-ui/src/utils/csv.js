// CSV export for tables in the static report: build the text, then download it.

// A cell that starts with one of these runs as a formula in a spreadsheet.
const FORMULA_START = /^[=+\-@\t\r]/;

/**
 * Quote one CSV cell. Doubles inner quotes and puts a ' in front of text a
 * spreadsheet would run as a formula (CSV injection).
 */
export const csvCell = (value) => {
  let text = value === null || value === undefined ? '' : String(value);
  if (FORMULA_START.test(text)) text = `'${text}`;
  return `"${text.replace(/"/g, '""')}"`;
};

/**
 * @param {Array<{header: string, value: function}>} columns
 * @param {Array<Object>} rows
 * @returns {string} CSV text, header line first, CRLF line ends
 */
export const toCsv = (columns, rows) => [
  columns.map(column => csvCell(column.header)).join(','),
  ...rows.map(row => columns.map(column => csvCell(column.value(row))).join(','))
].join('\r\n');

/** Save text as a file the browser downloads. */
export const downloadCsv = (filename, text) => {
  const blob = new Blob([text], { type: 'text/csv;charset=utf-8;' });
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
  URL.revokeObjectURL(url);
};
