from rich import print

def show_banner():

    banner = r"""
 ______     __     _______  
|___  /   /\\ \   / / ____| 
   / /   /  \\ \_/ / (___    
  / /   / /\ \\   / \___ \   
 / /__ / ____ \| |  ____) |  
/_____/_/    \_\_| |_____/   
"""

    # banner utama
    print(f"[bold green]{banner}[/bold green]")

    # garis
    print("[bold green]coffe[/bold green]")

    print("[bold green]EVM = 0xcff2ae6eb9fc8cca762055073cfc004f436219b0[/bold green]")


if __name__ == "__main__":
    show_banner()






