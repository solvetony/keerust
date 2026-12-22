import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import assert from 'node:assert/strict';

const source = readFileSync(process.argv[2], 'utf8');
assert.equal(createHash('sha256').update(source).digest('hex'), '9e04a06c9b4839e3aa26df7e7017828c9ff782e3e27cde770438059fc6c43507');
const begin = source.indexOf('async #getClipboardContent () {');
const end = source.indexOf('\n    }', begin);
assert(begin >= 0 && end > begin);
let types = ['text/plain'];
let reads = 0;
const Shell = {Global: {get: () => ({get_display: () => ({get_selection: () => ({
    get_mimetypes: () => types,
})})})}};
const Meta = {SelectionType: {SELECTION_CLIPBOARD: 1}};
const CLIPBOARD_TYPE = 1, CACHE_IMAGES = false;
class ClipboardEntry {isImage() {return false;}}
const load = eval('(' + source.slice(begin, end).replace('#getClipboardContent', 'function getClipboardContent') + '})');
const context = {extension: {clipboard: {get_content(_, type, callback) {
    reads++;
    callback(null, {get_size: () => 4, get_data: () => 'demo'});
}}}};
assert(await load.call(context) instanceof ClipboardEntry);
types.push('x-kde-passwordManagerHint');
assert.equal(await load.call(context), null);
assert.equal(reads, 1);
