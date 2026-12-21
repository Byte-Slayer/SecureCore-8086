include 'emu8086.inc'
.model small
.stack 100h

.data

; ---------- Session / monitoring variables ----------
current_role    db 0        ; 0 Guest, 1 User, 2 Admin
logged_in       db 0
failed_attempts db 0        ; consecutive failed logins (lock at 3)
success_logins  db 0
total_failed    db 0
denied_count    db 0
locked          db 0

; ---------- Credentials ----------
adm_user    db 'admin',0
adm_pass    db 'admin123',0
master_pin  db '8086',0

; ---------- User database (max 5 users) ----------
user_count  db 0
users_name  db 80 dup(0)    ; 5 slots x 16 bytes (15 chars + 0)
users_hash  db 80 dup(0)    ; 5 slots x 16 bytes (MD5 digest)

; ---------- Input buffers ----------
user_buf    db 20 dup(0)
pass_buf    db 20 dup(0)
pin_buf     db 8 dup(0)
an_buf      db 20 dup(0)
num_buf     db 5 dup(0)
msg_buf     db 50 dup(0)
enc_buf     db 50 dup(0)
dec_buf     db 50 dup(0)

; ---------- Password analyzer variables ----------
pw_len      db 0
cnt_up      db 0
cnt_lo      db 0
cnt_dg      db 0
cnt_sp      db 0
score       db 0
shift_val   db 0

; ---------- MD5 variables (each 32-bit value = dw low, dw high) ----------
; md_a..md_d are contiguous: after hashing these 16 bytes ARE the digest
md_a    dw 0,0
md_b    dw 0,0
md_c    dw 0,0
md_d    dw 0,0
w_a     dw 0,0              ; working copies for the 64 steps
w_b     dw 0,0
w_c     dw 0,0
w_d     dw 0,0
md_i    dw 0                ; step counter 0..63
md_g    dw 0                ; message word index
md_m    db 64 dup(0)        ; one 512-bit padded message block

; K[i] = floor(2^32 * abs(sin(i+1)))   (low word, high word)
md_k    dw 0A478h,0D76Ah, 0B756h,0E8C7h, 070DBh,02420h, 0CEEEh,0C1BDh
        dw 00FAFh,0F57Ch, 0C62Ah,04787h, 04613h,0A830h, 09501h,0FD46h
        dw 098D8h,06980h, 0F7AFh,08B44h, 05BB1h,0FFFFh, 0D7BEh,0895Ch
        dw 01122h,06B90h, 07193h,0FD98h, 0438Eh,0A679h, 00821h,049B4h
        dw 02562h,0F61Eh, 0B340h,0C040h, 05A51h,0265Eh, 0C7AAh,0E9B6h
        dw 0105Dh,0D62Fh, 01453h,00244h, 0E681h,0D8A1h, 0FBC8h,0E7D3h
        dw 0CDE6h,021E1h, 007D6h,0C337h, 00D87h,0F4D5h, 014EDh,0455Ah
        dw 0E905h,0A9E3h, 0A3F8h,0FCEFh, 002D9h,0676Fh, 04C8Ah,08D2Ah
        dw 03942h,0FFFAh, 0F681h,08771h, 06122h,06D9Dh, 0380Ch,0FDE5h
        dw 0EA44h,0A4BEh, 0CFA9h,04BDEh, 04B60h,0F6BBh, 0BC70h,0BEBFh
        dw 07EC6h,0289Bh, 027FAh,0EAA1h, 03085h,0D4EFh, 01D05h,00488h
        dw 0D039h,0D9D4h, 099E5h,0E6DBh, 07CF8h,01FA2h, 05665h,0C4ACh
        dw 02244h,0F429h, 0FF97h,0432Ah, 023A7h,0AB94h, 0A039h,0FC93h
        dw 059C3h,0655Bh, 0CC92h,08F0Ch, 0F47Dh,0FFEFh, 05DD1h,08584h
        dw 07E4Fh,06FA8h, 0E6E0h,0FE2Ch, 04314h,0A301h, 011A1h,04E08h
        dw 07E82h,0F753h, 0F235h,0BD3Ah, 0D2BBh,02AD7h, 0D391h,0EB86h

; per-step left-rotate amounts
md_s    db 7,12,17,22, 7,12,17,22, 7,12,17,22, 7,12,17,22
        db 5,9,14,20,  5,9,14,20,  5,9,14,20,  5,9,14,20
        db 4,11,16,23, 4,11,16,23, 4,11,16,23, 4,11,16,23
        db 6,10,15,21, 6,10,15,21, 6,10,15,21, 6,10,15,21

; ---------- Welcome screen ----------
w1  db 13,10
    db '  ============================================',13,10,'$'
w2  db '  |                                          |',13,10,'$'
w3  db '  |            S E C U R E C O R E           |',13,10,'$'
w4  db '  |                  8 0 8 6                 |',13,10,'$'
w5  db '  |                                          |',13,10,'$'
w6  db '  |   Computer Security & Access Control     |',13,10,'$'
w7  db '  |      System  (EMU8086 - COAL Project)    |',13,10,'$'
w8  db '  ============================================',13,10,'$'
w9  db 13,10,'  Welcome! Initializing security core...',13,10,'$'

; ---------- Main menu ----------
m_top   db 13,10
        db '  ============================================',13,10
        db '            SECURECORE - MAIN DASHBOARD',13,10
        db '  ============================================',13,10,'$'
m1  db '   [1] Authentication     (Login / Register)',13,10,'$'
m2  db '   [2] Password Analyzer  (Strength check)',13,10,'$'
m3  db '   [3] Encryption         (Caesar)   [User+]',13,10,'$'
m4  db '   [4] Security Monitor   (Admin only)',13,10,'$'
m0  db '   [0] Exit',13,10,'$'
m_line  db '  --------------------------------------------',13,10,'$'
m_role  db '   Current Role : $'
m_sess  db 13,10,'   Session      : $'
m_lk    db '   Login System : $'
m_in    db 'Logged In',13,10,'$'
m_out   db 'Not Logged In',13,10,'$'

role_guest  db 'Guest$'
role_user   db 'Normal User$'
role_admin  db 'Administrator$'
lk_active   db 'ACTIVE',13,10,'$'
lk_locked   db 'LOCKED',13,10,'$'

msg_choice  db 13,10,'   Enter your choice (0-4): $'
msg_sub     db 13,10,'   Enter your choice: $'

; ---------- General messages ----------
msg_invalid db 13,10,'   [ERROR] Invalid choice! Please enter 0 to 4.',13,10,'$'
msg_invsub  db 13,10,'   [ERROR] Invalid option! Try again.',13,10,'$'
msg_press   db 13,10,'   Press any key to continue...$'
msg_bye     db 13,10,'   [OK] Shutting down SecureCore 8086. Goodbye!',13,10,'$'

; ---------- Access denied ----------
ad_1    db 13,10,'   [ACCESS DENIED] You do not have permission for this feature.',13,10,'$'
ad_req  db '   Required role : $'
ad_your db '   Your role     : $'

; ---------- Module 1 : Authentication submenu ----------
au_title db 13,10
         db '  ============================================',13,10
         db '           MODULE 1 : AUTHENTICATION',13,10
         db '  ============================================',13,10,'$'
au_m1    db '   [1] Login / Logout',13,10,'$'
au_m2    db '   [2] Register New User',13,10,'$'
au_m3    db '   [3] Unlock login system  (Master PIN)',13,10,'$'
au_m4    db '   [4] Back to main menu',13,10,'$'

; ---------- Login screen ----------
a_title db 13,10
        db '  ============================================',13,10
        db '                  USER LOGIN',13,10
        db '  ============================================',13,10,'$'
a_attempt   db 13,10,'   Login attempt $'
a_of3       db ' of 3',13,10,13,10,'$'
a_user_p    db '   Username : $'
a_pass_p    db '   Password : $'
a_ok1       db 13,10,'   [SUCCESS] Access granted! Welcome.',13,10,'$'
a_ok2       db '   Logged in as : $'
a_fail      db 13,10,'   [FAILED] Invalid username or password.',13,10,'$'
a_left1     db '   Attempts remaining : $'
a_lock      db 13,10
            db '   [ALERT] 3 failed attempts! System is now LOCKED.',13,10
            db '   Use Authentication > Unlock (Master PIN) to recover.',13,10,'$'
a_locked    db 13,10
            db '   [DENIED] Login system is LOCKED due to repeated failures.',13,10,'$'
a_already   db 13,10,'   You are already logged in as : $'
a_logout_q  db 13,10,'   Do you want to logout? (Y/N): $'
a_logout_ok db 13,10,'   [OK] Logged out. Role reset to Guest.',13,10,'$'

; ---------- Registration screen ----------
rg_title db 13,10
         db '  ============================================',13,10
         db '              REGISTER NEW USER',13,10
         db '  ============================================',13,10,'$'
rg_cnt   db 13,10,'   Registered users : $'
rg_of5   db ' of 5',13,10,'$'
rg_full  db 13,10,'   [ERROR] User limit reached (max 5). Cannot register.',13,10,'$'
rg_user  db 13,10,'   New username (max 15) : $'
rg_pass  db '   New password (max 15) : $'
rg_eu    db 13,10,'   [ERROR] Username cannot be empty!',13,10,'$'
rg_ep    db 13,10,'   [ERROR] Password cannot be empty!',13,10,'$'
rg_dup   db 13,10,'   [REJECTED] Username already exists! Choose another.',13,10,'$'
rg_ok    db 13,10,'   [SUCCESS] User registered as Normal User.',13,10,'$'
rg_hash  db '   MD5 hash saved in RAM : $'

; ---------- Module 2 : Password analyzer ----------
pt_title db 13,10
         db '  ============================================',13,10
         db '          MODULE 2 : PASSWORD ANALYZER',13,10
         db '  ============================================',13,10,'$'
pt_prompt db 13,10,'   Enter password to analyze (max 15): $'
pt_empty  db 13,10,'   [ERROR] Password cannot be empty!',13,10,'$'
pt_head   db 13,10,'   ---------- ANALYSIS REPORT ----------',13,10,'$'
pt_len    db '   Length          : $'
pt_up     db '   Uppercase (A-Z) : $'
pt_lo     db '   Lowercase (a-z) : $'
pt_dg     db '   Digits (0-9)    : $'
pt_sp     db '   Special chars   : $'
pt_sc     db '   Score (out of 5): $'
pt_str    db 13,10,'   STRENGTH        : $'
sg_weak   db 'WEAK',13,10,'$'
sg_med    db 'MEDIUM',13,10,'$'
sg_strong db 'STRONG',13,10,'$'
sg_vs     db 'VERY STRONG',13,10,'$'
pt_sug    db 13,10,'   Suggestions:',13,10,'$'
pt_s_len  db '    - Use at least 8 characters.',13,10,'$'
pt_s_up   db '    - Add an UPPERCASE letter.',13,10,'$'
pt_s_lo   db '    - Add a lowercase letter.',13,10,'$'
pt_s_dg   db '    - Add a digit (0-9).',13,10,'$'
pt_s_sp   db '    - Add a special character (! @ # % ...).',13,10,'$'
pt_s_ok   db '    - None. Excellent password!',13,10,'$'

; ---------- Module 3 : Caesar cipher ----------
et_title db 13,10
         db '  ============================================',13,10
         db '        MODULE 3 : CAESAR CIPHER (ENC/DEC)',13,10
         db '  ============================================',13,10,'$'
et_m1    db '   [1] Encrypt a message',13,10,'$'
et_m2    db '   [2] Decrypt a message',13,10,'$'
et_m3    db '   [3] Back to main menu',13,10,'$'
et_msg_p db 13,10,'   Enter message (max 40 chars): $'
et_cip_p db 13,10,'   Enter encrypted text (max 40): $'
et_shift_p db '   Enter shift key (1-25): $'
et_empty db 13,10,'   [ERROR] Message cannot be empty!',13,10,'$'
et_badsh db 13,10,'   [ERROR] Shift must be a number from 1 to 25!',13,10,'$'
et_orig  db 13,10,'   Original  : $'
et_enc   db '   Encrypted : $'
et_dec   db '   Decrypted : $'
et_cip   db 13,10,'   Cipher    : $'
et_q_dec db 13,10,'   Decrypt it now? (Y/N): $'

; ---------- Unlock login system ----------
ul_title db 13,10
         db '  ============================================',13,10
         db '            UNLOCK LOGIN SYSTEM',13,10
         db '  ============================================',13,10,'$'
ul_notl  db 13,10,'   [INFO] System is not locked. Nothing to do.',13,10,'$'
ul_pin_p db 13,10,'   Enter Master PIN : $'
ul_ok    db 13,10,'   [SUCCESS] PIN accepted. Login system UNLOCKED.',13,10,'$'
ul_bad   db 13,10,'   [FAILED] Wrong Master PIN! Event recorded.',13,10,'$'

; ---------- Module 5 : Security monitor ----------
mt_title db 13,10
         db '  ============================================',13,10
         db '            MODULE 4 : SECURITY MONITOR',13,10
         db '  ============================================',13,10,'$'
mt_1     db 13,10,'   Successful logins        : $'
mt_2     db '   Total failed attempts    : $'
mt_3     db '   Current failed streak    : $'
mt_4     db '   Access denied events     : $'
mt_5     db '   Registered users (max 5) : $'
mt_lk    db '   Login system             : $'
mt_st    db 13,10,'   SECURITY STATUS : $'
mt_ok    db 'SECURE - No threats detected.',13,10,'$'
mt_warn  db 'WARNING - Suspicious activity detected!',13,10,'$'
mt_crit  db 'CRITICAL - System is LOCKED!',13,10,'$'

; ------------------------------------------------------------
;  CODE SEGMENT
; ------------------------------------------------------------
.code

main proc
    mov ax, @data
    mov ds, ax
    mov es, ax              ; ES = DS (needed by movsw / stosw)
    cld

    call clear_screen
    call show_welcome
    call wait_key

; ---------------- MAIN MENU LOOP ----------------
menu_loop:
    call clear_screen
    call show_menu
    call show_status

    lea dx, msg_choice
    call print_str
    call read_char
    call new_line

    cmp al, '1'
    je  go_auth
    cmp al, '2'
    je  go_pass
    cmp al, '3'
    je  go_enc
    cmp al, '4'
    je  go_mon
    cmp al, '0'
    je  go_exit

    lea dx, msg_invalid
    call print_str
    call wait_key
    jmp menu_loop

go_auth:
    call mod_auth
    jmp menu_loop
go_pass:
    call mod_pass
    jmp menu_loop
go_enc:
    mov al, 1               ; needs Normal User or higher
    call check_access
    cmp al, 1
    jne go_done
    call mod_enc
    jmp menu_loop
go_mon:
    mov al, 2               ; needs Administrator
    call check_access
    cmp al, 1
    jne go_done
    call mod_mon
    jmp menu_loop
go_done:
    jmp menu_loop

go_exit:
    lea dx, msg_bye
    call print_str
    mov ah, 4Ch
    int 21h
main endp

; ============================================================
;  MODULE 1 : AUTHENTICATION (submenu)
; ============================================================
mod_auth proc
au_menu:
    call clear_screen
    lea dx, au_title
    call print_str
    lea dx, au_m1
    call print_str
    lea dx, au_m2
    call print_str
    lea dx, au_m3
    call print_str
    lea dx, au_m4
    call print_str
    lea dx, msg_sub
    call print_str
    call read_char
    call new_line

    cmp al, '1'
    je  au_login
    cmp al, '2'
    je  au_reg
    cmp al, '3'
    je  au_unlock
    cmp al, '4'
    je  au_exit
    lea dx, msg_invsub
    call print_str
    call wait_key
    jmp au_menu
au_login:
    call mod_login
    jmp au_menu
au_reg:
    call mod_register
    jmp au_menu
au_unlock:
    call unlock_system
    jmp au_menu
au_exit:
    ret
mod_auth endp

; ============================================================
;  LOGIN / LOGOUT
; ============================================================
mod_login proc
    call clear_screen
    lea dx, a_title
    call print_str

    cmp locked, 1
    jne ml_chk_login
    jmp ml_locked

ml_chk_login:
    cmp logged_in, 1
    jne ml_try
    jmp ml_already

ml_try:
    lea dx, a_attempt
    call print_str
    mov dl, failed_attempts     ; attempt number 1..3
    add dl, '1'
    mov ah, 02h
    int 21h
    lea dx, a_of3
    call print_str

    lea dx, a_user_p
    call print_str
    lea dx, user_buf
    mov bh, 15
    mov bl, 0
    call read_string
    call new_line

    lea dx, a_pass_p
    call print_str
    lea dx, pass_buf
    mov bh, 15
    mov bl, 1                   ; show '*'
    call read_string
    call new_line

    call check_credentials      ; AL = 0 fail, 1 user, 2 admin
    cmp al, 0
    je  ml_fail

    mov current_role, al        ; ---- success ----
    mov logged_in, 1
    mov failed_attempts, 0
    inc success_logins
    lea dx, a_ok1
    call print_str
    lea dx, a_ok2
    call print_str
    call print_role
    call new_line
    jmp ml_end

ml_fail:                        ; ---- failure ----
    inc failed_attempts
    inc total_failed
    lea dx, a_fail
    call print_str
    cmp failed_attempts, 3
    jb  ml_again
    mov locked, 1               ; 3 failures -> LOCK
    lea dx, a_lock
    call print_str
    jmp ml_end

ml_again:
    lea dx, a_left1
    call print_str
    mov dl, 3
    sub dl, failed_attempts
    add dl, '0'
    mov ah, 02h
    int 21h
    call new_line
    jmp ml_try

ml_locked:
    lea dx, a_locked
    call print_str
    jmp ml_end

ml_already:
    lea dx, a_already
    call print_str
    call print_role
    call new_line
    lea dx, a_logout_q
    call print_str
    call read_char
    call new_line
    cmp al, 'Y'
    je  ml_do_logout
    cmp al, 'y'
    je  ml_do_logout
    jmp ml_end
ml_do_logout:
    mov logged_in, 0
    mov current_role, 0
    lea dx, a_logout_ok
    call print_str

ml_end:
    call wait_key
    ret
mod_login endp

; check_credentials : AL = 0 invalid, 1 normal user, 2 administrator
; admin  -> plain compare with admin/admin123
; others -> find username, MD5(password) compared with stored hash
check_credentials proc
    push bx
    push cx
    push si
    push di

    lea si, user_buf            ; ---- administrator? ----
    lea di, adm_user
    call compare_str
    cmp al, 1
    jne cc_try_user
    lea si, pass_buf
    lea di, adm_pass
    call compare_str
    cmp al, 1
    jne cc_fail
    mov al, 2
    jmp cc_end

cc_try_user:                    ; ---- registered user? ----
    call find_user              ; AL = slot index or 0FFh
    cmp al, 0FFh
    je  cc_fail
    mov bl, al
    mov bh, 0                   ; BX = slot index
    push bx
    lea si, pass_buf
    call md5_hash               ; digest now in md_a..md_d
    pop bx
    mov cl, 4
    shl bx, cl                  ; BX = index * 16
    lea di, users_hash
    add di, bx                  ; DI = stored hash of that user
    lea si, md_a                ; SI = freshly computed hash
    call compare_16
    cmp al, 1
    jne cc_fail
    mov al, 1
    jmp cc_end

cc_fail:
    mov al, 0
cc_end:
    pop di
    pop si
    pop cx
    pop bx
    ret
check_credentials endp

; find_user : looks for user_buf in the user table.
; Output AL = slot index (0..4) or 0FFh if not found
find_user proc
    push bx
    push cx
    push si
    push di
    mov bl, 0                   ; slot index
fu_loop:
    cmp bl, user_count
    jae fu_none
    mov al, bl
    mov ah, 0
    mov cl, 4
    shl ax, cl                  ; slot * 16
    lea di, users_name
    add di, ax
    lea si, user_buf
    call compare_str
    cmp al, 1
    je  fu_found
    inc bl
    jmp fu_loop
fu_found:
    mov al, bl
    jmp fu_end
fu_none:
    mov al, 0FFh
fu_end:
    pop di
    pop si
    pop cx
    pop bx
    ret
find_user endp

; ============================================================
;  REGISTER NEW USER
; ============================================================
mod_register proc
    call clear_screen
    lea dx, rg_title
    call print_str

    lea dx, rg_cnt
    call print_str
    mov al, user_count
    mov ah, 0
    call print_num
    lea dx, rg_of5
    call print_str

    cmp user_count, 5
    jb  rgs_go
    lea dx, rg_full             ; table full
    call print_str
    call wait_key
    ret

rgs_go:
    lea dx, rg_user
    call print_str
    lea dx, user_buf
    mov bh, 15
    mov bl, 0
    call read_string
    call new_line

    cmp byte ptr user_buf, 0    ; empty username?
    jne rgs_u1
    lea dx, rg_eu
    call print_str
    call wait_key
    ret

rgs_u1:
    lea si, user_buf            ; "admin" is reserved
    lea di, adm_user
    call compare_str
    cmp al, 1
    je  rgs_dup
    call find_user              ; duplicate username?
    cmp al, 0FFh
    jne rgs_dup

    lea dx, rg_pass
    call print_str
    lea dx, pass_buf
    mov bh, 15
    mov bl, 1                   ; hide password
    call read_string
    call new_line

    cmp byte ptr pass_buf, 0    ; empty password?
    jne rgs_p1
    lea dx, rg_ep
    call print_str
    call wait_key
    ret

rgs_p1:
    mov al, user_count          ; BX = slot * 16
    mov ah, 0
    mov bx, ax
    mov cl, 4
    shl bx, cl

    lea si, user_buf            ; save username in its slot
    lea di, users_name
    add di, bx
    mov cx, 8
    cld
    rep movsw

    push bx
    lea si, pass_buf            ; MD5 of the password
    call md5_hash
    pop bx

    lea si, md_a                ; save the 16-byte hash in RAM
    lea di, users_hash
    add di, bx
    mov cx, 8
    rep movsw

    inc user_count
    lea dx, rg_ok
    call print_str
    lea dx, rg_hash
    call print_str
    call print_hash
    call new_line
    call wait_key
    ret

rgs_dup:
    lea dx, rg_dup
    call print_str
    call wait_key
    ret
mod_register endp

; ============================================================
;  MD5 (RFC 1321) - 16-bit implementation
;  A 32-bit value lives in memory as: low word, high word
;  (exactly the little-endian layout MD5 needs).
; ============================================================

; md5_init : load the standard starting values A,B,C,D
md5_init proc
    mov md_a,   2301h
    mov md_a+2, 6745h           ; A = 67452301
    mov md_b,   0AB89h
    mov md_b+2, 0EFCDh          ; B = EFCDAB89
    mov md_c,   0DCFEh
    mov md_c+2, 098BAh          ; C = 98BADCFE
    mov md_d,   5476h
    mov md_d+2, 1032h           ; D = 10325476
    ret
md5_init endp

; md5_hash : SI = 0-terminated string (max 15 chars)
; Output   : 16-byte digest at md_a (md_a..md_d)
md5_hash proc
    push ax
    push bx
    push cx
    push dx
    push si
    push di

    call md5_init

    lea di, md_m                ; clear the 64-byte block
    mov cx, 32
    mov ax, 0
    cld
    rep stosw

    lea di, md_m                ; copy the message
    mov cx, 0
mh_cp:
    mov al, [si]
    cmp al, 0
    je  mh_pad
    mov [di], al
    inc si
    inc di
    inc cx
    jmp mh_cp
mh_pad:
    mov byte ptr [di], 80h      ; padding: a single 1 bit
    mov ax, cx
    shl ax, 1
    shl ax, 1
    shl ax, 1                   ; length in BITS
    lea di, md_m
    add di, 56
    mov [di], ax                ; 64-bit length field (low part)

    call md5_block

    pop di
    pop si
    pop dx
    pop cx
    pop bx
    pop ax
    ret
md5_hash endp

; md5_block : processes md_m with all 64 operations
md5_block proc
    push ax
    push bx
    push cx
    push dx
    push si
    push di

    lea si, md_a                ; working copy w = state
    lea di, w_a
    mov cx, 8
    cld
    rep movsw
    mov md_i, 0

mb_loop:
    cmp md_i, 16
    jae mb_d2
    jmp mb_r1
mb_d2:
    cmp md_i, 32
    jae mb_d3
    jmp mb_r2
mb_d3:
    cmp md_i, 48
    jae mb_d4
    jmp mb_r3
mb_d4:
    jmp mb_r4

; ---- round 1 : F = (B and C) or (not B and D) , g = i ----
mb_r1:
    mov ax, md_i
    mov md_g, ax
    mov ax, w_b
    and ax, w_c
    mov bx, w_b
    not bx
    and bx, w_d
    or  ax, bx
    mov dx, w_b+2
    and dx, w_c+2
    mov bx, w_b+2
    not bx
    and bx, w_d+2
    or  dx, bx
    jmp mb_common

; ---- round 2 : F = (D and B) or (not D and C) , g = (5i+1) mod 16 ----
mb_r2:
    mov ax, md_i
    mov cx, ax
    shl ax, 1
    shl ax, 1
    add ax, cx
    inc ax
    and ax, 0Fh
    mov md_g, ax
    mov ax, w_d
    and ax, w_b
    mov bx, w_d
    not bx
    and bx, w_c
    or  ax, bx
    mov dx, w_d+2
    and dx, w_b+2
    mov bx, w_d+2
    not bx
    and bx, w_c+2
    or  dx, bx
    jmp mb_common

; ---- round 3 : F = B xor C xor D , g = (3i+5) mod 16 ----
mb_r3:
    mov ax, md_i
    add ax, ax
    add ax, md_i
    add ax, 5
    and ax, 0Fh
    mov md_g, ax
    mov ax, w_b
    xor ax, w_c
    xor ax, w_d
    mov dx, w_b+2
    xor dx, w_c+2
    xor dx, w_d+2
    jmp mb_common

; ---- round 4 : F = C xor (B or not D) , g = 7i mod 16 ----
mb_r4:
    mov ax, md_i
    mov cx, ax
    shl ax, 1
    shl ax, 1
    shl ax, 1
    sub ax, cx
    and ax, 0Fh
    mov md_g, ax
    mov bx, w_d
    not bx
    or  bx, w_b
    mov ax, w_c
    xor ax, bx
    mov bx, w_d+2
    not bx
    or  bx, w_b+2
    mov dx, w_c+2
    xor dx, bx

; ---- common part: F = F + A + K[i] + M[g] ; B = B + rotl(F,s[i]) ----
mb_common:
    add ax, w_a
    adc dx, w_a+2

    mov si, md_i                ; + K[i]
    shl si, 1
    shl si, 1
    add si, offset md_k
    add ax, [si]
    adc dx, [si+2]

    mov si, md_g                ; + M[g]
    shl si, 1
    shl si, 1
    add si, offset md_m
    add ax, [si]
    adc dx, [si+2]

    lea si, md_s                ; CL = s[i]
    add si, md_i
    mov cl, [si]
    mov ch, 0
mb_rot:                         ; rotate DX:AX left by CL
    shl ax, 1
    rcl dx, 1
    adc ax, 0
    loop mb_rot

    add ax, w_b                 ; new B = B + rotated F
    adc dx, w_b+2

    mov bx, w_d                 ; A = D
    mov w_a, bx
    mov bx, w_d+2
    mov w_a+2, bx
    mov bx, w_c                 ; D = C
    mov w_d, bx
    mov bx, w_c+2
    mov w_d+2, bx
    mov bx, w_b                 ; C = B
    mov w_c, bx
    mov bx, w_b+2
    mov w_c+2, bx
    mov w_b, ax                 ; B = new value
    mov w_b+2, dx

    inc md_i
    cmp md_i, 64
    jae mb_fin
    jmp mb_loop

mb_fin:                         ; state = state + working values
    mov ax, w_a
    add md_a, ax
    mov ax, w_a+2
    adc md_a+2, ax
    mov ax, w_b
    add md_b, ax
    mov ax, w_b+2
    adc md_b+2, ax
    mov ax, w_c
    add md_c, ax
    mov ax, w_c+2
    adc md_c+2, ax
    mov ax, w_d
    add md_d, ax
    mov ax, w_d+2
    adc md_d+2, ax

    pop di
    pop si
    pop dx
    pop cx
    pop bx
    pop ax
    ret
md5_block endp

; print_hash : prints the 16-byte digest (md_a..md_d) as 32 hex digits
print_hash proc
    push ax
    push bx
    push cx
    push si
    lea si, md_a
    mov cx, 16
ph_loop:
    mov bl, [si]
    mov al, bl
    shr al, 1
    shr al, 1
    shr al, 1
    shr al, 1
    call print_hexdigit
    mov al, bl
    and al, 0Fh
    call print_hexdigit
    inc si
    loop ph_loop
    pop si
    pop cx
    pop bx
    pop ax
    ret
print_hash endp

; print_hexdigit : AL = 0..15 -> prints '0'..'9','a'..'f'
print_hexdigit proc
    push ax
    push dx
    cmp al, 10
    jb  phd_num
    add al, 'a'-10
    jmp phd_out
phd_num:
    add al, '0'
phd_out:
    mov dl, al
    mov ah, 02h
    int 21h
    pop dx
    pop ax
    ret
print_hexdigit endp

; ============================================================
;  MODULE 2 : PASSWORD STRENGTH ANALYZER
; ============================================================
mod_pass proc
    call clear_screen
    lea dx, pt_title
    call print_str
    lea dx, pt_prompt
    call print_str
    lea dx, an_buf
    mov bh, 15
    mov bl, 0
    call read_string
    call new_line

    cmp byte ptr an_buf, 0
    jne mp_go
    lea dx, pt_empty
    call print_str
    call wait_key
    ret

mp_go:
    call analyze_password
    call show_analysis
    call wait_key
    ret
mod_pass endp

analyze_password proc
    push ax
    push si

    mov pw_len, 0
    mov cnt_up, 0
    mov cnt_lo, 0
    mov cnt_dg, 0
    mov cnt_sp, 0
    mov score, 0

    lea si, an_buf
az_loop:
    mov al, [si]
    cmp al, 0
    je  az_scored
    inc pw_len

    cmp al, 'A'
    jb  az_notup
    cmp al, 'Z'
    ja  az_notup
    inc cnt_up
    jmp az_next
az_notup:
    cmp al, 'a'
    jb  az_notlo
    cmp al, 'z'
    ja  az_notlo
    inc cnt_lo
    jmp az_next
az_notlo:
    cmp al, '0'
    jb  az_special
    cmp al, '9'
    ja  az_special
    inc cnt_dg
    jmp az_next
az_special:
    inc cnt_sp
az_next:
    inc si
    jmp az_loop

az_scored:
    cmp pw_len, 8
    jb  az_s1
    inc score
az_s1:
    cmp cnt_up, 0
    je  az_s2
    inc score
az_s2:
    cmp cnt_lo, 0
    je  az_s3
    inc score
az_s3:
    cmp cnt_dg, 0
    je  az_s4
    inc score
az_s4:
    cmp cnt_sp, 0
    je  az_end
    inc score
az_end:
    pop si
    pop ax
    ret
analyze_password endp

show_analysis proc
    push ax
    push bx
    push dx
    push si

    lea dx, pt_head
    call print_str
    lea dx, pt_len
    lea si, pw_len
    call print_stat
    lea dx, pt_up
    lea si, cnt_up
    call print_stat
    lea dx, pt_lo
    lea si, cnt_lo
    call print_stat
    lea dx, pt_dg
    lea si, cnt_dg
    call print_stat
    lea dx, pt_sp
    lea si, cnt_sp
    call print_stat
    lea dx, pt_sc
    lea si, score
    call print_stat

    lea dx, pt_str
    call print_str
    cmp pw_len, 6
    jb  sa_weak
    cmp score, 2
    jbe sa_weak
    cmp score, 3
    je  sa_med
    cmp score, 4
    je  sa_strong
    lea dx, sg_vs
    jmp sa_show
sa_weak:
    lea dx, sg_weak
    jmp sa_show
sa_med:
    lea dx, sg_med
    jmp sa_show
sa_strong:
    lea dx, sg_strong
sa_show:
    call print_str

    lea dx, pt_sug
    call print_str
    mov bl, 0
    cmp pw_len, 8
    jae sa_c1
    lea dx, pt_s_len
    call print_str
    mov bl, 1
sa_c1:
    cmp cnt_up, 0
    jne sa_c2
    lea dx, pt_s_up
    call print_str
    mov bl, 1
sa_c2:
    cmp cnt_lo, 0
    jne sa_c3
    lea dx, pt_s_lo
    call print_str
    mov bl, 1
sa_c3:
    cmp cnt_dg, 0
    jne sa_c4
    lea dx, pt_s_dg
    call print_str
    mov bl, 1
sa_c4:
    cmp cnt_sp, 0
    jne sa_c5
    lea dx, pt_s_sp
    call print_str
    mov bl, 1
sa_c5:
    cmp bl, 0
    jne sa_end
    lea dx, pt_s_ok
    call print_str
sa_end:
    pop si
    pop dx
    pop bx
    pop ax
    ret
show_analysis endp

; ============================================================
;  MODULE 3 : CAESAR CIPHER (needs role >= Normal User)
; ============================================================
mod_enc proc
en_menu:
    call clear_screen
    lea dx, et_title
    call print_str
    lea dx, et_m1
    call print_str
    lea dx, et_m2
    call print_str
    lea dx, et_m3
    call print_str
    lea dx, msg_sub
    call print_str
    call read_char
    call new_line

    cmp al, '1'
    je  en_enc
    cmp al, '2'
    je  en_dec
    cmp al, '3'
    je  en_exit
    lea dx, msg_invsub
    call print_str
    call wait_key
    jmp en_menu
en_enc:
    call do_encrypt
    jmp en_menu
en_dec:
    call do_decrypt
    jmp en_menu
en_exit:
    ret
mod_enc endp

do_encrypt proc
    lea dx, et_msg_p
    call print_str
    lea dx, msg_buf
    mov bh, 40
    mov bl, 0
    call read_string
    call new_line
    cmp byte ptr msg_buf, 0
    jne de_ok1
    lea dx, et_empty
    call print_str
    call wait_key
    ret

de_ok1:
    call ask_shift
    cmp al, 0
    jne de_ok2
    lea dx, et_badsh
    call print_str
    call wait_key
    ret

de_ok2:
    mov shift_val, al
    mov bl, al
    lea si, msg_buf
    lea di, enc_buf
    call caesar

    lea dx, et_orig
    call print_str
    lea si, msg_buf
    call print_zstr
    call new_line
    lea dx, et_enc
    call print_str
    lea si, enc_buf
    call print_zstr
    call new_line

    lea dx, et_q_dec
    call print_str
    call read_char
    call new_line
    cmp al, 'Y'
    je  de_dec
    cmp al, 'y'
    je  de_dec
    jmp de_end
de_dec:
    mov bl, 26
    sub bl, shift_val
    lea si, enc_buf
    lea di, dec_buf
    call caesar
    lea dx, et_dec
    call print_str
    lea si, dec_buf
    call print_zstr
    call new_line
de_end:
    call wait_key
    ret
do_encrypt endp

do_decrypt proc
    lea dx, et_cip_p
    call print_str
    lea dx, msg_buf
    mov bh, 40
    mov bl, 0
    call read_string
    call new_line
    cmp byte ptr msg_buf, 0
    jne dd_ok1
    lea dx, et_empty
    call print_str
    call wait_key
    ret

dd_ok1:
    call ask_shift
    cmp al, 0
    jne dd_ok2
    lea dx, et_badsh
    call print_str
    call wait_key
    ret

dd_ok2:
    mov bl, 26
    sub bl, al
    lea si, msg_buf
    lea di, dec_buf
    call caesar

    lea dx, et_cip
    call print_str
    lea si, msg_buf
    call print_zstr
    call new_line
    lea dx, et_dec
    call print_str
    lea si, dec_buf
    call print_zstr
    call new_line
    call wait_key
    ret
do_decrypt endp

ask_shift proc
    lea dx, et_shift_p
    call print_str
    lea dx, num_buf
    mov bh, 2
    mov bl, 0
    call read_string
    call new_line
    call parse_shift
    ret
ask_shift endp

parse_shift proc
    push bx
    push cx
    push si
    lea si, num_buf
    mov al, [si]
    cmp al, '0'
    jb  ps_bad
    cmp al, '9'
    ja  ps_bad
    sub al, '0'
    mov bl, al
    inc si
    mov al, [si]
    cmp al, 0
    je  ps_check
    cmp al, '0'
    jb  ps_bad
    cmp al, '9'
    ja  ps_bad
    sub al, '0'
    mov cl, al
    mov al, bl
    mov bh, 10
    mul bh
    add al, cl
    mov bl, al
ps_check:
    mov al, bl
    cmp al, 1
    jb  ps_bad
    cmp al, 25
    ja  ps_bad
    jmp ps_end
ps_bad:
    mov al, 0
ps_end:
    pop si
    pop cx
    pop bx
    ret
parse_shift endp

caesar proc
    push ax
    push si
    push di
cz_loop:
    mov al, [si]
    cmp al, 0
    je  cz_end
    cmp al, 'A'
    jb  cz_store
    cmp al, 'Z'
    ja  cz_lower
    sub al, 'A'
    add al, bl
    cmp al, 26
    jb  cz_up_ok
    sub al, 26
cz_up_ok:
    add al, 'A'
    jmp cz_store
cz_lower:
    cmp al, 'a'
    jb  cz_store
    cmp al, 'z'
    ja  cz_store
    sub al, 'a'
    add al, bl
    cmp al, 26
    jb  cz_lo_ok
    sub al, 26
cz_lo_ok:
    add al, 'a'
cz_store:
    mov [di], al
    inc si
    inc di
    jmp cz_loop
cz_end:
    mov byte ptr [di], 0
    pop di
    pop si
    pop ax
    ret
caesar endp

; ============================================================
;  ACCESS CHECK + UNLOCK
; ============================================================
; check_access : AL = required role.  Output AL = 1 granted, 0 denied.
check_access proc
    push bx
    push dx
    mov bl, al
    cmp current_role, bl
    jb  ca_deny
    mov al, 1
    jmp ca_end
ca_deny:
    inc denied_count
    lea dx, ad_1
    call print_str
    lea dx, ad_req
    call print_str
    mov al, bl
    call print_role_al
    call new_line
    lea dx, ad_your
    call print_str
    call print_role
    call new_line
    call wait_key
    mov al, 0
ca_end:
    pop dx
    pop bx
    ret
check_access endp

unlock_system proc
    call clear_screen
    lea dx, ul_title
    call print_str
    cmp locked, 1
    je  ulk_go
    lea dx, ul_notl
    call print_str
    call wait_key
    ret
ulk_go:
    lea dx, ul_pin_p
    call print_str
    lea dx, pin_buf
    mov bh, 4
    mov bl, 1
    call read_string
    call new_line
    lea si, pin_buf
    lea di, master_pin
    call compare_str
    cmp al, 1
    jne ulk_bad
    mov locked, 0
    mov failed_attempts, 0
    lea dx, ul_ok
    call print_str
    call wait_key
    ret
ulk_bad:
    inc total_failed
    lea dx, ul_bad
    call print_str
    call wait_key
    ret
unlock_system endp

; ============================================================
;  MODULE 4 : SECURITY MONITOR (Administrator only)
; ============================================================
mod_mon proc
    call clear_screen
    lea dx, mt_title
    call print_str
    lea dx, mt_1
    lea si, success_logins
    call print_stat
    lea dx, mt_2
    lea si, total_failed
    call print_stat
    lea dx, mt_3
    lea si, failed_attempts
    call print_stat
    lea dx, mt_4
    lea si, denied_count
    call print_stat
    lea dx, mt_5
    lea si, user_count
    call print_stat
    lea dx, mt_lk
    call print_str
    call print_lock

    lea dx, mt_st
    call print_str
    cmp locked, 1
    je  mo_crit
    cmp failed_attempts, 0
    ja  mo_warn
    cmp total_failed, 3
    jae mo_warn
    cmp denied_count, 3
    jae mo_warn
    lea dx, mt_ok
    jmp mo_show
mo_crit:
    lea dx, mt_crit
    jmp mo_show
mo_warn:
    lea dx, mt_warn
mo_show:
    call print_str
    call wait_key
    ret
mod_mon endp

; ============================================================
; ============================================================
;  SCREEN PROCEDURES
; ============================================================
show_welcome proc
    lea dx, w1
    call print_str
    lea dx, w2
    call print_str
    lea dx, w3
    call print_str
    lea dx, w4
    call print_str
    lea dx, w5
    call print_str
    lea dx, w6
    call print_str
    lea dx, w7
    call print_str
    lea dx, w2
    call print_str
    lea dx, w8
    call print_str
    lea dx, w9
    call print_str
    ret
show_welcome endp

show_menu proc
    lea dx, m_top
    call print_str
    lea dx, m1
    call print_str
    lea dx, m2
    call print_str
    lea dx, m3
    call print_str
    lea dx, m4
    call print_str
    lea dx, m0
    call print_str
    lea dx, m_line
    call print_str
    ret
show_menu endp

show_status proc
    lea dx, m_role
    call print_str
    call print_role

    lea dx, m_sess
    call print_str
    cmp logged_in, 1
    je  ss_in
    lea dx, m_out
    jmp ss_p
ss_in:
    lea dx, m_in
ss_p:
    call print_str
    lea dx, m_lk
    call print_str
    call print_lock
    lea dx, m_line
    call print_str
    ret
show_status endp

print_lock proc
    push dx
    cmp locked, 1
    je  pl_lk
    lea dx, lk_active
    jmp pl_p
pl_lk:
    lea dx, lk_locked
pl_p:
    call print_str
    pop dx
    ret
print_lock endp

print_role_al proc
    push dx
    cmp al, 2
    je  pa_admin
    cmp al, 1
    je  pa_user
    lea dx, role_guest
    jmp pa_p
pa_admin:
    lea dx, role_admin
    jmp pa_p
pa_user:
    lea dx, role_user
pa_p:
    call print_str
    pop dx
    ret
print_role_al endp

print_role proc
    push ax
    mov al, current_role
    call print_role_al
    pop ax
    ret
print_role endp

; ============================================================
;  UTILITY PROCEDURES
; ============================================================
clear_screen proc
    push ax
    mov ax, 0003h
    int 10h
    pop ax
    ret
clear_screen endp

print_str proc
    push ax
    mov ah, 09h
    int 21h
    pop ax
    ret
print_str endp

print_zstr proc
    push ax
    push dx
    push si
pz_loop:
    mov dl, [si]
    cmp dl, 0
    je  pz_end
    mov ah, 02h
    int 21h
    inc si
    jmp pz_loop
pz_end:
    pop si
    pop dx
    pop ax
    ret
print_zstr endp

print_stat proc
    push ax
    call print_str
    mov al, [si]
    mov ah, 0
    call print_num
    call new_line
    pop ax
    ret
print_stat endp

print_num proc
    push ax
    push bx
    push cx
    push dx
    mov cx, 0
    mov bx, 10
pn_div:
    mov dx, 0
    div bx
    push dx
    inc cx
    cmp ax, 0
    jne pn_div
pn_out:
    pop dx
    add dl, '0'
    mov ah, 02h
    int 21h
    loop pn_out
    pop dx
    pop cx
    pop bx
    pop ax
    ret
print_num endp

read_char proc
    mov ah, 01h
    int 21h
    ret
read_char endp

new_line proc
    push ax
    push dx
    mov ah, 02h
    mov dl, 13
    int 21h
    mov dl, 10
    int 21h
    pop dx
    pop ax
    ret
new_line endp

wait_key proc
    push ax
    push dx
    lea dx, msg_press
    call print_str
    mov ah, 08h
    int 21h
    pop dx
    pop ax
    ret
wait_key endp

; read_string : DX = buffer, BH = max length, BL = 0 echo / 1 '*'
read_string proc
    push ax
    push cx
    push dx
    push si
    mov si, dx
    mov cx, 0
rs_loop:
    mov ah, 08h
    int 21h
    cmp al, 13
    je  rs_done
    cmp al, 8
    je  rs_back
    cmp cl, bh
    jae rs_loop
    mov [si], al
    inc si
    inc cx
    mov dl, al
    cmp bl, 1
    jne rs_show
    mov dl, '*'
rs_show:
    mov ah, 02h
    int 21h
    jmp rs_loop
rs_back:
    cmp cx, 0
    je  rs_loop
    dec si
    dec cx
    mov ah, 02h
    mov dl, 8
    int 21h
    mov dl, ' '
    int 21h
    mov dl, 8
    int 21h
    jmp rs_loop
rs_done:
    mov byte ptr [si], 0
    pop si
    pop dx
    pop cx
    pop ax
    ret
read_string endp

; compare_str : SI, DI = 0-terminated strings. AL = 1 equal, 0 different
compare_str proc
    push si
    push di
cs_loop:
    mov al, [si]
    cmp al, [di]
    jne cs_diff
    cmp al, 0
    je  cs_same
    inc si
    inc di
    jmp cs_loop
cs_same:
    mov al, 1
    jmp cs_end
cs_diff:
    mov al, 0
cs_end:
    pop di
    pop si
    ret
compare_str endp

; compare_16 : SI, DI -> two 16-byte blocks. AL = 1 equal, 0 different
compare_16 proc
    push si
    push di
    push cx
    mov cx, 16
c16_loop:
    mov al, [si]
    cmp al, [di]
    jne c16_diff
    inc si
    inc di
    loop c16_loop
    mov al, 1
    jmp c16_end
c16_diff:
    mov al, 0
c16_end:
    pop cx
    pop di
    pop si
    ret
compare_16 endp

end main