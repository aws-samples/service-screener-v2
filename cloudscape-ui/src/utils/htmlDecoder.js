/**
 * Decode HTML entities and Unicode escapes
 * @param {string} html - HTML string with potential entities and escapes
 * @returns {string} Decoded HTML
 */
export const decodeHtml = (html) => {
  if (!html) return '';
  
  // Create a temporary element to decode HTML entities
  const txt = document.createElement('textarea');
  txt.innerHTML = html;
  let decoded = txt.value;
  
  // Decode Unicode escapes like \u2019
  try {
    decoded = decoded.replace(/\\u[\dA-F]{4}/gi, (match) => {
      return String.fromCharCode(parseInt(match.replace(/\\u/g, ''), 16));
    });
  } catch (e) {
    console.warn('Failed to decode Unicode escapes:', e);
  }
  
  return decoded;
};

/**
 * Render HTML string safely
 * @param {string} html - HTML string to render
 * @returns {Object} Props for dangerouslySetInnerHTML
 */
export const renderHtml = (html) => {
  return { __html: decodeHtml(html) };
};

/**
 * A resource name as plain text. The scan bolds a few names for the old HTML
 * report (services/iam/Iam.py writes 'User::<b>root_id</b>'); React shows them
 * as text, so the tags would appear literally. Only <b> and </b> are removed.
 * @param {*} name - Resource name from __affectedResources or a findings row
 * @returns {string}
 */
export const resourceText = (name) => String(name ?? '').replace(/<\/?b>/gi, '');
