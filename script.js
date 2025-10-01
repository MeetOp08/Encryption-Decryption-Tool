// ---------------- CLASSIC CIPHERS ----------------

// Caesar Cipher
function caesarEncrypt(text, shift) {
    shift = parseInt(shift);
    if (isNaN(shift)) return "Error: Shift must be a number!";
    let result = "";
    for (let char of text) {
        if (char.match(/[a-z]/i)) {
            let code = char.charCodeAt(0);
            let base = (code >= 65 && code <= 90) ? 65 : 97;
            result += String.fromCharCode((code - base + shift + 26) % 26 + base);
        } else result += char;
    }
    return result;
}

function caesarDecrypt(text, shift) {
    return caesarEncrypt(text, -shift);
}

// Vigenère Cipher
function vigenereEncrypt(text, key) {
    if (!key) return "Error: Key cannot be empty!";
    let result = "";
    key = key.toUpperCase();
    let j = 0;
    for (let char of text) {
        if (char.match(/[a-z]/i)) {
            let code = char.charCodeAt(0);
            let base = (code >= 65 && code <= 90) ? 65 : 97;
            let shift = key[j % key.length].charCodeAt(0) - 65;
            result += String.fromCharCode((code - base + shift) % 26 + base);
            j++;
        } else result += char;
    }
    return result;
}

function vigenereDecrypt(text, key) {
    if (!key) return "Error: Key cannot be empty!";
    let result = "";
    key = key.toUpperCase();
    let j = 0;
    for (let char of text) {
        if (char.match(/[a-z]/i)) {
            let code = char.charCodeAt(0);
            let base = (code >= 65 && code <= 90) ? 65 : 97;
            let shift = key[j % key.length].charCodeAt(0) - 65;
            result += String.fromCharCode((code - base - shift + 26) % 26 + base);
            j++;
        } else result += char;
    }
    return result;
}

// Playfair Cipher (simplified)
function playfairEncrypt(text, key) {
    if (!key) return "Error: Key cannot be empty!";
    key = key.toUpperCase().replace(/J/g,'I').replace(/[^A-Z]/g,'');
    text = text.toUpperCase().replace(/J/g,'I').replace(/[^A-Z]/g,'');
    
    let matrix = [];
    let used = {};
    for (let char of key) if (!used[char]) { matrix.push(char); used[char]=true; }
    for (let i=0;i<26;i++){ let c=String.fromCharCode(65+i); if(!used[c]) matrix.push(c);}
    
    function findPos(c){ let idx = matrix.indexOf(c); return [Math.floor(idx/5), idx%5]; }
    
    let pairs = [];
    for (let i=0;i<text.length;i+=2){
        let a=text[i], b=text[i+1]||'X';
        if(a===b) { b='X'; i--; }
        pairs.push([a,b]);
    }

    let result="";
    for (let [a,b] of pairs){
        let [r1,c1]=findPos(a), [r2,c2]=findPos(b);
        if(r1===r2) { result+=matrix[r1*5 + (c1+1)%5]+matrix[r2*5 + (c2+1)%5]; }
        else if(c1===c2) { result+=matrix[((r1+1)%5)*5 + c1]+matrix[((r2+1)%5)*5 + c2]; }
        else { result+=matrix[r1*5 + c2]+matrix[r2*5 + c1]; }
    }
    return result;
}

function playfairDecrypt(text, key){
    if (!key) return "Error: Key cannot be empty!";
    key = key.toUpperCase().replace(/J/g,'I').replace(/[^A-Z]/g,'');
    text = text.toUpperCase().replace(/[^A-Z]/g,'');
    
    let matrix = [];
    let used = {};
    for (let char of key) if (!used[char]) { matrix.push(char); used[char]=true; }
    for (let i=0;i<26;i++){ let c=String.fromCharCode(65+i); if(!used[c]) matrix.push(c);}
    
    function findPos(c){ let idx = matrix.indexOf(c); return [Math.floor(idx/5), idx%5]; }

    let pairs = [];
    for (let i=0;i<text.length;i+=2){ pairs.push([text[i], text[i+1]||'X']); }

    let result="";
    for (let [a,b] of pairs){
        let [r1,c1]=findPos(a), [r2,c2]=findPos(b);
        if(r1===r2) { result+=matrix[r1*5 + (c1+4)%5]+matrix[r2*5 + (c2+4)%5]; }
        else if(c1===c2) { result+=matrix[((r1+4)%5)*5 + c1]+matrix[((r2+4)%5)*5 + c2]; }
        else { result+=matrix[r1*5 + c2]+matrix[r2*5 + c1]; }
    }
    return result;
}

// Monoalphabetic Cipher
function monoEncrypt(text, key){
    if(!key) return "Error: Key cannot be empty!";
    key = key.toUpperCase().replace(/[^A-Z]/g,'');
    if(key.length<26) return "Error: Key must be 26 unique letters!";
    let map = {};
    for(let i=0;i<26;i++) map[String.fromCharCode(65+i)] = key[i];
    return text.toUpperCase().split("").map(c=>c.match(/[A-Z]/)?map[c]:c).join("");
}

function monoDecrypt(text,key){
    if(!key) return "Error: Key cannot be empty!";
    key = key.toUpperCase().replace(/[^A-Z]/g,'');
    if(key.length<26) return "Error: Key must be 26 unique letters!";
    let map = {};
    for(let i=0;i<26;i++) map[key[i]]=String.fromCharCode(65+i);
    return text.toUpperCase().split("").map(c=>c.match(/[A-Z]/)?map[c]:c).join("");
}

// OTP Cipher
function otpEncrypt(text,key){
    if(!key || key.length<text.length) return "Error: OTP key must be same length as text!";
    let res="";
    for(let i=0;i<text.length;i++){
        res+=String.fromCharCode(text.charCodeAt(i) ^ key.charCodeAt(i));
    }
    return res.split("").map(c=>c.charCodeAt(0)).join(" ");
}

function otpDecrypt(text,key){
    if(!key) return "Error: OTP key required!";
    let codes = text.split(" ").map(c=>parseInt(c));
    let res="";
    for(let i=0;i<codes.length;i++){
        res+=String.fromCharCode(codes[i] ^ key.charCodeAt(i));
    }
    return res;
}

// AES
function aesEncrypt(text, key) { if(!key) return "Error: Key cannot be empty!"; return CryptoJS.AES.encrypt(text,key).toString();}
function aesDecrypt(text, key){ if(!key) return "Error: Key cannot be empty!"; try{ let bytes=CryptoJS.AES.decrypt(text,key); let res=bytes.toString(CryptoJS.enc.Utf8); return res||"Error: Invalid key/ciphertext";}catch{return"Error: Invalid key/ciphertext";}}

// ---------------- EVENT LISTENERS ----------------
document.getElementById("encryptBtn").addEventListener("click", () => {
    const algo = document.getElementById("algorithm").value;
    const text = document.getElementById("text").value;
    const key = document.getElementById("key").value;
    if (!text) { document.getElementById("result").innerText="Error: Text cannot be empty!"; return;}
    let res="";
    switch(algo){
        case "caesar": res=caesarEncrypt(text,key); break;
        case "vigenere": res=vigenereEncrypt(text,key); break;
        case "playfair": res=playfairEncrypt(text,key); break;
        case "mono": res=monoEncrypt(text,key); break;
        case "otp": res=otpEncrypt(text,key); break;
        case "aes": res=aesEncrypt(text,key); break;
    }
    document.getElementById("result").innerText=res;
});

document.getElementById("decryptBtn").addEventListener("click", () => {
    const algo = document.getElementById("algorithm").value;
    const text = document.getElementById("text").value;
    const key = document.getElementById("key").value;
    if (!text) { document.getElementById("result").innerText="Error: Text cannot be empty!"; return;}
    let res="";
    switch(algo){
        case "caesar": res=caesarDecrypt(text,key); break;
        case "vigenere": res=vigenereDecrypt(text,key); break;
        case "playfair": res=playfairDecrypt(text,key); break;
        case "mono": res=monoDecrypt(text,key); break;
        case "otp": res=otpDecrypt(text,key); break;
        case "aes": res=aesDecrypt(text,key); break;
    }
    document.getElementById("result").innerText=res;
});
