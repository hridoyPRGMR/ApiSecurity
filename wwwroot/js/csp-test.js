// External JavaScript file - should be allowed by CSP
console.log("✅ External script loaded successfully - CSP allows 'self'");

function checkCSPHeaders() {
    const statusDiv = document.getElementById('cspStatus');
    
    // Make a request to see headers
    fetch(window.location.href, { cache: 'no-cache' })
        .then(response => {
            console.log('🔍 All Response Headers:');
            response.headers.forEach((value, key) => {
                console.log(`  ${key}: ${value}`);
            });
            
            const csp = response.headers.get('Content-Security-Policy');
            const xFrameOptions = response.headers.get('X-Frame-Options');
            const xContentType = response.headers.get('X-Content-Type-Options');
            const xXSSProtection = response.headers.get('X-XSS-Protection');
            
            if (csp) {
                statusDiv.innerHTML = `
                    <p style="color: green;"><strong>✅ CSP Active:</strong></p>
                    <pre style="background: #f5f5f5; padding: 10px; border-radius: 4px; font-size: 12px; overflow-x: auto;">${csp}</pre>
                `;
                
                // Check if unsafe-inline is present
                if (csp.includes('unsafe-inline')) {
                    statusDiv.innerHTML += '<p style="color: orange;">⚠️ Development mode: Inline scripts allowed</p>';
                } else {
                    statusDiv.innerHTML += '<p style="color: green;">🛡️ Production mode: Inline scripts blocked</p>';
                }
                
                // Show other security headers
                statusDiv.innerHTML += '<h4>Other Security Headers:</h4>';
                statusDiv.innerHTML += `<ul>`;
                if (xFrameOptions) statusDiv.innerHTML += `<li><strong>X-Frame-Options:</strong> ${xFrameOptions}</li>`;
                if (xContentType) statusDiv.innerHTML += `<li><strong>X-Content-Type-Options:</strong> ${xContentType}</li>`;
                if (xXSSProtection) statusDiv.innerHTML += `<li><strong>X-XSS-Protection:</strong> ${xXSSProtection}</li>`;
                statusDiv.innerHTML += '</ul>';
                
            } else {
                statusDiv.innerHTML = `
                    <p style="color: red;">❌ No CSP headers found</p>
                    <h4>Debug Information:</h4>
                    <ul>
                        <li><strong>Current URL:</strong> ${window.location.href}</li>
                        <li><strong>User Agent:</strong> ${navigator.userAgent}</li>
                        <li><strong>Headers Received:</strong> ${response.headers.keys ? Array.from(response.headers.keys()).join(', ') : 'Unable to read'}</li>
                    </ul>
                    <p><strong>Try:</strong></p>
                    <ol>
                        <li>Restart your application</li>
                        <li>Clear browser cache</li>
                        <li>Check browser Network tab for actual headers</li>
                        <li>Try accessing /api/XssDemo endpoint directly</li>
                    </ol>
                `;
            }
        })
        .catch(error => {
            statusDiv.innerHTML = `
                <p style="color: red;">❌ Error checking headers: ${error.message}</p>
                <h4>Debug Information:</h4>
                <ul>
                    <li><strong>Error Type:</strong> ${error.name}</li>
                    <li><strong>Error Stack:</strong> ${error.stack}</li>
                    <li><strong>Current URL:</strong> ${window.location.href}</li>
                </ul>
            `;
            console.error('Error fetching headers:', error);
        });
}

function testInlineScript() {
    const resultDiv = document.getElementById('inlineResult');
    
    try {
        // This will try to execute inline JavaScript
        const scriptElement = document.createElement('script');
        scriptElement.innerHTML = 'alert("Inline script executed via createElement!");';
        document.head.appendChild(scriptElement);
        
        resultDiv.innerHTML = '<p style="color: red;">❌ Inline script via createElement executed</p>';
    } catch (error) {
        resultDiv.innerHTML = `<p style="color: green;">✅ Inline script blocked: ${error.message}</p>`;
    }
}

function simulateXSS() {
    const resultDiv = document.getElementById('xssResult');
    
    // This simulates what happens when user content is displayed without sanitization
    const maliciousContent = '<img src="x" onerror="alert(\'XSS via onerror event!\')"> <script>alert("XSS via script tag!");</script>';
    
    // This is DANGEROUS in real applications
    resultDiv.innerHTML = maliciousContent;
    
    // Add explanation
    setTimeout(() => {
        resultDiv.innerHTML += '<p style="color: blue; margin-top: 10px;"><strong>Note:</strong> If no alerts appeared, CSP successfully blocked the XSS!</p>';
    }, 1000);
}

async function testVulnerableEndpoint() {
    const payload = document.getElementById('maliciousPayload').value;
    const resultDiv = document.getElementById('vulnApiResult');
    
    try {
        const response = await fetch('/api/XssDemo/vulnerable', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ 
                authorId: 'test-user', 
                text: payload 
            })
        });
        
        if (response.ok) {
            resultDiv.innerHTML = '<p style="color: green;">✅ Payload sent to vulnerable endpoint (stored in database)</p>';
        } else {
            resultDiv.innerHTML = '<p style="color: red;">❌ Request failed</p>';
        }
    } catch (error) {
        resultDiv.innerHTML = `<p style="color: red;">❌ Error: ${error.message}</p>`;
    }
}

async function testSafeEndpoint() {
    const payload = document.getElementById('maliciousPayload').value;
    const resultDiv = document.getElementById('safeApiResult');
    
    try {
        const response = await fetch('/api/XssDemo/safe', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ 
                authorId: 'test-user', 
                text: payload 
            })
        });
        
        if (response.ok) {
            resultDiv.innerHTML = '<p style="color: green;">✅ Payload sent to safe endpoint (sanitized by server)</p>';
        } else {
            resultDiv.innerHTML = '<p style="color: red;">❌ Request failed</p>';
        }
    } catch (error) {
        resultDiv.innerHTML = `<p style="color: red;">❌ Error: ${error.message}</p>`;
    }
}

async function loadComments() {
    const displayDiv = document.getElementById('commentsDisplay');
    
    try {
        const response = await fetch('/api/XssDemo');
        const comments = await response.json();
        
        if (comments.length === 0) {
            displayDiv.innerHTML = '<p>No comments found. Try posting some first!</p>';
            return;
        }
        
        displayDiv.innerHTML = '<h4>Stored Comments:</h4>' + 
            comments.map(comment => `
                <div style="border: 1px solid #ddd; padding: 10px; margin: 5px 0;">
                    <strong>Author:</strong> ${escapeHtml(comment.authorId)}<br>
                    <strong>Text:</strong> ${escapeHtml(comment.text)}<br>
                    <small><strong>ID:</strong> ${comment.id}</small>
                </div>
            `).join('');
            
    } catch (error) {
        displayDiv.innerHTML = `<p style="color: red;">❌ Error loading comments: ${error.message}</p>`;
    }
}

// Helper function to safely escape HTML
function escapeHtml(text) {
    const div = document.createElement('div');
    div.textContent = text;
    return div.innerHTML;
}

// Auto-check CSP on page load
document.addEventListener('DOMContentLoaded', function() {
    checkCSPHeaders();
    
    // Show current environment
    const isDev = window.location.hostname === 'localhost' || window.location.hostname === '127.0.0.1';
    console.log(`🔧 Environment detected: ${isDev ? 'Development' : 'Production'}`);
});