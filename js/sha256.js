class SHA256 {
    constructor() {
        this.init();
        this.bindEvents();
        this.loadTheme();
    }

    init() {
        // SHA-256 constants
        this.K = [
            0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5,
            0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
            0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
            0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
            0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc,
            0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
            0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
            0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
            0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
            0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
            0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3,
            0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
            0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5,
            0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
            0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
            0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
        ];
    }

    // SHA-256 core functions
    rightRotate(value, shift) {
        return (value >>> shift) | (value << (32 - shift));
    }

    sha256(message) {
        // Convert message to byte array
        let msgBytes = new TextEncoder().encode(message);
        
        // Pre-processing
        let bitLen = msgBytes.length * 8;
        let padded = this.padMessage(msgBytes);
        
        // Initialize hash values
        let h0 = 0x6a09e667, h1 = 0xbb67ae85, h2 = 0x3c6ef372, h3 = 0xa54ff53a;
        let h4 = 0x510e527f, h5 = 0x9b05688c, h6 = 0x1f83d9ab, h7 = 0x5be0cd19;
        
        // Process message in 512-bit chunks
        for (let i = 0; i < padded.length; i += 64) {
            let chunk = padded.slice(i, i + 64);
            let w = new Array(64);
            
            // Copy chunk into first 16 words of message schedule
            for (let j = 0; j < 16; j++) {
                w[j] = (chunk[j*4] << 24) | (chunk[j*4+1] << 16) | 
                       (chunk[j*4+2] << 8) | (chunk[j*4+3]);
            }
            
            // Extend the first 16 words into remaining 48 words
            for (let j = 16; j < 64; j++) {
                let s0 = this.rightRotate(w[j-15], 7) ^ this.rightRotate(w[j-15], 18) ^ (w[j-15] >>> 3);
                let s1 = this.rightRotate(w[j-2], 17) ^ this.rightRotate(w[j-2], 19) ^ (w[j-2] >>> 10);
                w[j] = (w[j-16] + s0 + w[j-7] + s1) >>> 0;
            }
            
            // Initialize working variables
            let a = h0, b = h1, c = h2, d = h3;
            let e = h4, f = h5, g = h6, h = h7;
            
            // Compression function main loop
            for (let j = 0; j < 64; j++) {
                let S1 = this.rightRotate(e, 6) ^ this.rightRotate(e, 11) ^ this.rightRotate(e, 25);
                let ch = (e & f) ^ (~e & g);
                let temp1 = (h + S1 + ch + this.K[j] + w[j]) >>> 0;
                let S0 = this.rightRotate(a, 2) ^ this.rightRotate(a, 13) ^ this.rightRotate(a, 22);
                let maj = (a & b) ^ (a & c) ^ (b & c);
                let temp2 = (S0 + maj) >>> 0;
                
                h = g; g = f; f = e; e = (d + temp1) >>> 0;
                d = c; c = b; b = a; a = (temp1 + temp2) >>> 0;
            }
            
            // Add compressed chunk to current hash value
            h0 = (h0 + a) >>> 0; h1 = (h1 + b) >>> 0;
            h2 = (h2 + c) >>> 0; h3 = (h3 + d) >>> 0;
            h4 = (h4 + e) >>> 0; h5 = (h5 + f) >>> 0;
            h6 = (h6 + g) >>> 0; h7 = (h7 + h) >>> 0;
        }
        
        // Produce final hash value
        return this.toHexString(h0) + this.toHexString(h1) + this.toHexString(h2) + 
               this.toHexString(h3) + this.toHexString(h4) + this.toHexString(h5) + 
               this.toHexString(h6) + this.toHexString(h7);
    }

    padMessage(msgBytes) {
        let len = msgBytes.length;
        let bitLen = len * 8;
        
        // Padding: 1 bit + zeros + 64-bit length
        let paddedLen = Math.ceil((len + 9) / 64) * 64;
        let padded = new Uint8Array(paddedLen);
        
        // Copy original message
        padded.set(msgBytes);
        
        // Append 1 bit (0x80)
        padded[len] = 0x80;
        
        // Append length as 64-bit big-endian integer
        let view = new DataView(padded.buffer);
        view.setUint32(paddedLen - 8, Math.floor(bitLen / 0x100000000), false);
        view.setUint32(paddedLen - 4, bitLen >>> 0, false);
        
        return padded;
    }

    toHexString(word) {
        let hex = '';
        for (let i = 28; i >= 0; i -= 4) {
            hex += ((word >>> i) & 0xf).toString(16);
        }
        return hex;
    }

    async hashFile(file) {
        return new Promise((resolve) => {
            const reader = new FileReader();
            reader.onload = (e) => {
                const arrayBuffer = e.target.result;
                const wordArray = this.arrayBufferToWordArray(arrayBuffer);
                const hash = this.sha256(wordArray);
                resolve(hash);
            };
            reader.readAsArrayBuffer(file);
        });
    }

    arrayBufferToWordArray(arrayBuffer) {
        const uint8Array = new Uint8Array(arrayBuffer);
        let binaryString = '';
        for (let i = 0; i < uint8Array.length; i++) {
            binaryString += String.fromCharCode(uint8Array[i]);
        }
        return binaryString;
    }

    bindEvents() {
        const hashBtn = document.getElementById('hash-btn');
        const clearBtn = document.getElementById('clear-btn');
        const copyBtn = document.getElementById('copy-btn');
        const textInput = document.getElementById('text-input');
        const fileInput = document.getElementById('file-input');
        const hashOutput = document.getElementById('hash-output');
        const darkModeToggle = document.getElementById('dark-mode-toggle');

        hashBtn.addEventListener('click', () => this.generateHash());
        clearBtn.addEventListener('click', () => this.clearAll());
        copyBtn.addEventListener('click', () => this.copyHash());
        darkModeToggle.addEventListener('click', (e) => {
            e.preventDefault();
            this.toggleDarkMode();
        });

        // Enter key to generate hash
        textInput.addEventListener('keydown', (e) => {
            if (e.ctrlKey && e.key === 'Enter') {
                this.generateHash();
            }
        });

        // File input change
        fileInput.addEventListener('change', (e) => {
            if (e.target.files.length > 0) {
                textInput.value = `File: ${e.target.files[0].name}`;
                this.generateHash();
            }
        });

        // Enable copy button when hash is generated
        hashOutput.addEventListener('input', () => {
            this.updateCopyButton();
        });
    }

    async generateHash() {
        const textInput = document.getElementById('text-input');
        const fileInput = document.getElementById('file-input');
        const hashOutput = document.getElementById('hash-output');
        const hashIndicator = document.getElementById('hash-indicator');
        const hashBtn = document.getElementById('hash-btn');

        // Show loading state
        hashBtn.classList.add('loading');
        hashIndicator.style.background = '#f59e0b'; // Yellow for loading

        try {
            let hash;
            
            if (fileInput.files.length > 0) {
                // Hash file
                hash = await this.hashFile(fileInput.files[0]);
            } else {
                // Hash text
                const input = textInput.value.trim();
                if (!input) {
                    throw new Error('Please enter some text or select a file');
                }
                hash = this.sha256(input);
            }
            
            hashOutput.value = hash;
            this.updateCopyButton();
            hashIndicator.classList.add('ready');
            
        } catch (error) {
            hashOutput.value = `Error: ${error.message}`;
            hashIndicator.style.background = 'var(--error)';
        } finally {
            hashBtn.classList.remove('loading');
        }
    }

    clearAll() {
        document.getElementById('text-input').value = '';
        document.getElementById('file-input').value = '';
        document.getElementById('hash-output').value = '';
        document.getElementById('hash-indicator').classList.remove('ready');
        this.updateCopyButton();
    }

    copyHash() {
        const hashOutput = document.getElementById('hash-output');
        const copyBtn = document.getElementById('copy-btn');
        
        if (hashOutput.value) {
            hashOutput.select();
            document.execCommand('copy');
            
            // Visual feedback
            const originalText = copyBtn.textContent;
            copyBtn.textContent = 'Copied!';
            copyBtn.style.background = 'var(--success)';
            
            setTimeout(() => {
                copyBtn.textContent = originalText;
                copyBtn.style.background = '';
            }, 2000);
        }
    }

    updateCopyButton() {
        const hashOutput = document.getElementById('hash-output');
        const copyBtn = document.getElementById('copy-btn');
        copyBtn.disabled = !hashOutput.value.trim();
    }

    loadTheme() {
        const theme = localStorage.getItem('theme') || 'light';
        document.documentElement.setAttribute('data-theme', theme);
    }

    toggleDarkMode() {
        const currentTheme = document.documentElement.getAttribute('data-theme');
        const newTheme = currentTheme === 'dark' ? 'light' : 'dark';
        document.documentElement.setAttribute('data-theme', newTheme);
        localStorage.setItem('theme', newTheme);
    }
}

// Initialize the app when DOM is loaded
document.addEventListener('DOMContentLoaded', () => {
    new SHA256();
});