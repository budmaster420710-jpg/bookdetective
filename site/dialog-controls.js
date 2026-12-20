const bookDialog = document.querySelector('#book-dialog');
document.querySelector('#close-book-dialog').addEventListener('click', () => bookDialog.close());
document.querySelector('#cancel-book-dialog').addEventListener('click', () => bookDialog.close());
bookDialog.addEventListener('cancel', event => { event.preventDefault(); bookDialog.close(); });

const scannerDialog = document.querySelector('#scanner-dialog');
document.querySelector('#close-scanner-dialog').addEventListener('click', () => scannerDialog.close());
