# Remaining Tasks: Secure Communication Suite

**Deadline:** Friday, 18 December 2026
**Submit:** final report (Word + PDF) and the project code as a zip

Tick each box when its task is finished.

---

## 1. Small code fixes (optional, but they make the demo smoother)

- [ ] **A. Fit the window to the screen.** The right edge of the window is cut off on smaller or scaled screens, which hides the "Decrypt file…" button.
- [ ] **B. Clear server error messages.** A wrong server password, or a server that is already running, currently prints a long error (a traceback). Replace it with a one-line message.
- [ ] **C. Login hint.** When chat login fails, suggest "Register on server first". The chat server keeps its own accounts, separate from the app login.
- [ ] **D. Push the fixes to GitHub.**

## 2. Understand the code (for demos and questions, 30% of the presentation grade)

- [ ] **13. Module-by-module walkthrough.** Every team member should be able to answer the phase questions from the specification:
  - Phase 1: What are the key components? Which cryptographic techniques are used? What does each module do?
  - Phase 2: How does the block cipher module work? What is the role of the public-key module? How does hashing ensure integrity?
  - Phase 3: How does key management secure key distribution and storage? Which authentication mechanisms are used? How are user identities verified?
  - Phase 4: How are the modules integrated? What tests were run? How does the suite secure internet services?

## 3. Deliverables

- [ ] **14. Test report.** List the test cases and their results (58 automated tests), plus the manual GUI and chat tests. Highlight the attacks the tests show are blocked: tampering, replay, reordering, a fake server (man-in-the-middle), a wrong key, and password guessing (account lockout).
- [ ] **15. Final report (Word + PDF).** Cover the four sections the report is graded on, 25% each:
  - Literature survey: AES vs DES, RSA vs ECC, SHA-256 vs MD5, password hashing, TLS
  - Research objectives
  - Methodology: design, modules, protocol, tools
  - Analysis of results and conclusions, including limitations (no forward secrecy; the bug in the specification's skeleton code) and future work
- [ ] **16. Presentation slides.** Cover all four phases and include a live demo.
- [ ] **17. Code zip.** Package the project without the `data/` folder (it holds test accounts and keys).

## 4. Team actions (only you can do these)

- [ ] Make the GitHub repository **private**: https://github.com/Caroleid590/cryptography
- [ ] Add teammates as collaborators (Settings → Collaborators).
- [ ] Collect **group member names and student IDs** for the report cover page.
- [ ] Rehearse the demo (see below).

---

## Demo checklist

1. Terminal 1: `python main.py server`. Choose a password you will remember, and note the fingerprint it prints.
2. Terminal 2: `python main.py`. Create a user, e.g. **carol**.
3. Terminal 3: `python main.py`. Create a second user, e.g. **bob**.
4. In each window, open the Secure Chat tab and click **Connect**. Check that the fingerprint matches, then click **Register on server**, then **Log in**.
5. Show a group message, a private message ("To" field), the ✓ SHA-256 line, and someone leaving the chat.
6. Show the AES tab (encrypt, decrypt, then change one character to show tampering is detected), the Hashing tab (match and mismatch), RSA (sign and verify), and the Key Manager.
7. Run `python -m unittest discover -s tests -v` to show all 58 tests passing.

---

## Already done

- [x] Project setup and GitHub repository
- [x] Phase 1 design document: `docs/phase1_design.md`
- [x] Block cipher, public-key and hashing modules (Phase 2)
- [x] Key management and authentication modules (Phase 3)
- [x] Secure chat protocol, server and client, and the GUI (Phase 4)
- [x] 58 automated tests, all passing
