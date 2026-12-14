const signupForm = document.getElementById("signup-form");
const resetPasswordForm = document.getElementById("reset-password-form");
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

function showClientError(event, errorMessage) {
  if (!(clientError instanceof HTMLElement)) {
    return;
  }
  if (errorMessage) {
    event.preventDefault();
    clientError.textContent = errorMessage;
    clientError.classList.remove("hidden");
  } else {
    clientError.textContent = "";
    clientError.classList.add("hidden");
  }
}

if (signupForm instanceof HTMLFormElement) {
  signupForm.addEventListener("submit", (event) => {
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

    showClientError(event, errorMessage);
  });
}

if (resetPasswordForm instanceof HTMLFormElement) {
  resetPasswordForm.addEventListener("submit", (event) => {
    const passwordInput = document.getElementById("password");
    const confirmInput = document.getElementById("confirm_password");

    const password = passwordInput instanceof HTMLInputElement ? passwordInput.value : "";
    const confirmPassword = confirmInput instanceof HTMLInputElement ? confirmInput.value : "";

    let errorMessage = validatePassword(password, "", "");
    if (!errorMessage && password !== confirmPassword) {
      errorMessage = "Passwords do not match.";
    }

    showClientError(event, errorMessage);
  });
}
