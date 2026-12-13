const form = document.getElementById("signup-form");
const clientError = document.getElementById("client-error");

function validatePassword(password, username, email) {
  if (password.length < 10 || password.length > 128) {
    return "Password must be 10–128 characters long.";
  }
  if (!/[A-Z]/.test(password)) {
    return "Password must include at least 1 uppercase letter.";
  }
  if (!/[0-9]/.test(password)) {
    return "Password must include at least 1 number.";
  }
  if (!/[^A-Za-z0-9\s]/.test(password)) {
    return "Password must include at least 1 special character.";
  }

  const lowerPassword = password.toLowerCase();
  if (username.length >= 4 && lowerPassword.includes(username.toLowerCase())) {
    return "Password must not contain your username.";
  }

  const emailLocalPart = email.split("@")[0] ?? "";
  if (emailLocalPart.length >= 4 && lowerPassword.includes(emailLocalPart.toLowerCase())) {
    return "Password must not contain your email address.";
  }

  return "";
}

if (form instanceof HTMLFormElement && clientError instanceof HTMLElement) {
  form.addEventListener("submit", (event) => {
    const usernameInput = document.getElementById("username");
    const emailInput = document.getElementById("email");
    const passwordInput = document.getElementById("password");

    const username = usernameInput instanceof HTMLInputElement ? usernameInput.value.trim() : "";
    const email = emailInput instanceof HTMLInputElement ? emailInput.value.trim() : "";
    const password = passwordInput instanceof HTMLInputElement ? passwordInput.value : "";

    const usernameRegex = /^[a-zA-Z0-9_]{3,32}$/;
    let errorMessage = "";

    if (!usernameRegex.test(username)) {
      errorMessage =
        "Username must be 3–32 characters and can only contain letters, numbers, and underscores.";
    } else {
      errorMessage = validatePassword(password, username, email);
    }

    if (errorMessage) {
      event.preventDefault();
      clientError.textContent = errorMessage;
      clientError.classList.remove("hidden");
    } else {
      clientError.textContent = "";
      clientError.classList.add("hidden");
    }
  });
}
