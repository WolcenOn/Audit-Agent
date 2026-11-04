const form=document.getElementById('login-form');
const error=document.getElementById('login-error');
form.addEventListener('submit',async(e)=>{
  e.preventDefault(); error.textContent='';
  const body={username:document.getElementById('username').value.trim(),password:document.getElementById('password').value};
  try{
    const r=await fetch('/api/v1/auth/login',{method:'POST',headers:{'Content-Type':'application/json'},credentials:'same-origin',body:JSON.stringify(body)});
    if(!r.ok){ error.textContent='Invalid username or password.'; return; }
    location.href='/';
  }catch{ error.textContent='Hub unavailable.'; }
});
