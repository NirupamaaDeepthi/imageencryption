from PIL import Image, ImageDraw

img = Image.new('RGB', (400, 300), color='white')
draw = ImageDraw.Draw(img)

draw.rectangle([50, 50, 150, 150], fill='blue', outline='black')
draw.ellipse([200, 50, 350, 200], fill='red', outline='black')
draw.rectangle([100, 200, 300, 250], fill='green', outline='black')

draw.text((120, 120), "Secret Image", fill='white')
draw.text((50, 260), "Top Secret - Encrypt Me!", fill='black')

img.save('test_image.png')
print("Test image created: test_image.png")