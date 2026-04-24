import tkinter as tk
from tkinter import scrolledtext
from tkinter import filedialog
from tkinter import messagebox
import re # regexp
import numpy as np

BYTES_SHOW = 25 # сколько байт отобразить (с каждого конца по BYTES_SHOW) (если отображается по 4 байта то сколько групп по 4 байта)
MAX_BYTE = 255

def is_prime(n: int)->bool:
    # любое число можно представить в виде 6k...6k+5
    # из которых только 6k+1 и 6k+5(6k-1) могут быть простыми
    # остальные составные (делятся на 2 или 3)(6k+ 2 3 4)
    if n<2: return False
    if n==2 or n==3: return True
    if n%2==0 or n%3==0: return False

    i = 5
    while i*i < n:
        if n%i==0 or n%(i+2)==0:
            return False
        i+=6
    return True

def check_p_q(n: int)->bool:
    if not is_prime(n): return False
    if n % 4 == 3: 
        return True
    else:
        return False
    
def check_b(b: int, p: int, q: int)->bool:
    if b < p*q:
        return True
    else:
        return False

def create_str(data: np.ndarray)->str:
    return " ".join(map(str, data))

def show_bytes_in_widget(data: np.ndarray, widget: scrolledtext.ScrolledText,):
    str = ""
    if len(data) > BYTES_SHOW*2:
        str = create_str(data[:BYTES_SHOW]) + ' ... ' + create_str(data[len(data)-BYTES_SHOW:])
    else:
        str = create_str(data)

    widget.config(state=tk.NORMAL)
    widget.delete("1.0", tk.END)
    widget.insert(tk.INSERT, str)
    widget.config(state=tk.DISABLED)

def check_input(p: str, q: str, b: str)->tuple[int, int, int] | None:
    if p=='' or q=='' or b=='':
        messagebox.showerror("Ошибка", "p, q, b должны быть введены")
        return None
    
    p = int(p)
    q = int(q)
    b = int(b)
    
    if not check_p_q(p):
        messagebox.showerror("Ошибка", "р должно быть простым и р%4==3")
        return None

    if not check_p_q(q):
        messagebox.showerror("Ошибка", "q должно быть простым и q%4==3")
        return None

    if not check_b(b, p, q):
        messagebox.showerror("Ошибка", "b должно быть меньше p*q")
        return None
    
    return p, q, b

def encrypt(p: str, q: str, b: str, inpf_text: scrolledtext.ScrolledText, outpf_text: scrolledtext.ScrolledText):
    res = check_input(p, q, b)
    if res is None:
        return
    p, q, b = res
    
    path = filedialog.askopenfilename(
        title="Выберите файл",
        filetypes=(("All files", "*.*"),))
    
    content = []
    with open(path, 'rb') as f:
        content = np.fromfile(f, dtype=np.uint8)
    show_bytes_in_widget(content, inpf_text)

    content = content.astype(np.uint32)
    n = p*q
    cipher = (content*(content + b))%n
    show_bytes_in_widget(cipher, outpf_text)

    savepath = path + '.encr'
    with open(savepath, 'wb') as f:
        cipher.tofile(f)

# x1*a + y1*b = d1, где d1 = НОД(a, b).
def euclid_ext(a: int, b: int)->tuple[int, int, int]:
    d0 = a
    d1 = b
    x0 = 1
    x1 = 0
    y0 = 0
    y1 = 1

    while d1 > 1:
        q = d0 // d1
        d2 = d0 % d1
        x2 = x0 - q*x1
        y2 = y0 - q*y1
        d0 = d1
        d1 = d2
        x0 = x1
        x1 = x2
        y0 = y1
        y1 = y2
    
    return x1, y1, d1

# a^z mod n
def fast_exp(a: int, z: int, n: int)->int:
    a1 = a
    z1 = z
    x = 1
    while z1 != 0:
        while (z1 % 2)==0:
            z1 //= 2
            a1 = (a1*a1)%n
        z1 -= 1
        x = (x*a1)%n
    return x

def count_mi(di : int, b: int, n: int)->int:
    mi = 0
    if (di - b)%2 == 0:
        mi = ((-b + di)/2)%n
    else:
        mi = ((-b + n + di)/2)%n
    return mi

def decrypt_block(c: np.uint32, p: int, q: int, b: int, n: int)->np.uint8:
    D = (b*b + 4*c)%n

    # поиск корня из дискриминанта по китайской теореме
    # можно fastexp
    mp = fast_exp(D, (p+1)/4, p) # sqrt(D) mod p
    mq = fast_exp(D, (q+1)/4, q) # sqrt(D) mod q

    yp, yq, _ = euclid_ext(p, q)

    res = 0
    d = (yp*p*mq + yq*q*mp)%n
    if (res:=count_mi(d, b, n)) <= MAX_BYTE: return np.uint8(res)
    d = n - d
    if (res:=count_mi(d, b, n)) <= MAX_BYTE: return np.uint8(res)
    d = (yp*p*mq - yq*q*mp)%n
    if (res:=count_mi(d, b, n)) <= MAX_BYTE: return np.uint8(res)
    d = n - d
    if (res:=count_mi(d, b, n)) <= MAX_BYTE: return np.uint8(res)
    return np.uint8(0)

def decrypt(p: str, q: str, b: str, inpf_text: scrolledtext.ScrolledText, outpf_text: scrolledtext.ScrolledText):
    res = check_input(p, q, b)
    if res is None:
        return
    p, q, b = res
    
    path = filedialog.askopenfilename(
        title="Выберите файл",
        filetypes=(("Encrypted files", "*.encr"),))
    
    content = []
    with open(path, 'rb') as f:
        content = np.fromfile(f, dtype=np.uint32)
    show_bytes_in_widget(content, inpf_text)
    
    v_decrypt_block = np.vectorize(decrypt_block, otypes=[np.uint8])
    decr = v_decrypt_block(content, p, q, b, p*q)
    show_bytes_in_widget(decr, outpf_text)

    savepath = path[:len(path) - len('.encr')]
    dot_pos = savepath.rfind(".")
    savepath = savepath[:dot_pos] + '-decr' + savepath[dot_pos:]
    with open(savepath, 'wb') as f:
        decr.tofile(f)

def check_reg_input(text):
    if re.fullmatch(r"^[0-9]*$", text):
        return True
    return False

class App(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("Криптосистема Рабина")
        self.geometry("800x400")
        self.columnconfigure((1,2), weight=1)
        self.rowconfigure((0, 1, 2, 3, 4, 5, 6, 7), weight=1)

        inp_lbl = tk.Label(self, text="Исходный файл:")
        inp_lbl.grid(row=0, column=1, pady=10)
        inp_text = scrolledtext.ScrolledText(self)
        inp_text.config(state=tk.DISABLED)
        inp_text.grid(row=1, column=1, rowspan=7, pady=10, sticky='nsew')

        outp_lbl = tk.Label(self, text="Преобразованный файл:")
        outp_lbl.grid(row=0, column=2, pady=10)
        outp_text = scrolledtext.ScrolledText(self)
        outp_text.config(state=tk.DISABLED)
        outp_text.grid(row=1, column=2, rowspan=7, pady=10, sticky='nsew')

        # функция check_reg_input регистрируется в интерпретаторе TCL(язык библиотеки tkinter) 
        # и возвращается имя созданной tcl-команды 
        tcl_check_reg_inp = self.register(check_reg_input)

        p_lbl = tk.Label(self, text="Введите p:")
        p_lbl.grid(row=0, column=0, pady=10)
        p_entry = tk.Entry(self, validate="key", validatecommand=(tcl_check_reg_inp, '%P'))
        p_entry.grid(row=1, column=0, sticky='ew', padx=10, pady=10)

        q_lbl = tk.Label(self, text="Введите q:")
        q_lbl.grid(row=2, column=0, pady=10)
        q_entry = tk.Entry(self, validate="key", validatecommand=(tcl_check_reg_inp, '%P'))
        q_entry.grid(row=3, column=0, sticky='ew', padx=10, pady=10)

        b_lbl = tk.Label(self, text="Введите b:")
        b_lbl.grid(row=4, column=0, pady=10)
        b_entry = tk.Entry(self, validate="key", validatecommand=(tcl_check_reg_inp, '%P'))
        b_entry.grid(row=5, column=0, sticky='ew', padx=10, pady=10)

        btn_encr = tk.Button(self, text="Шифровать", anchor='center', command=lambda: encrypt(p_entry.get(), q_entry.get(), b_entry.get(), inp_text, outp_text))
        btn_encr.grid(column=0, row=6, sticky='ew', padx=10, pady=(10, 0))
        btn_decr = tk.Button(self, text="Дешифровать", anchor='center', command=lambda: decrypt(p_entry.get(), q_entry.get(), b_entry.get(), inp_text, outp_text))
        btn_decr.grid(column=0, row=7, sticky='ew', padx=10, pady=10)

if __name__=='__main__':
    app = App()
    app.mainloop()