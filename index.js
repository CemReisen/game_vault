require('dotenv').config(); // .env dosyasını yüklemek için dotenv'i çağırdık

const express = require('express');
const bcrypt = require('bcryptjs'); //Şifreleme için bcrypt'i çağırdık
const jwt = require('jsonwebtoken'); //JWT için jsonwebtoken'ı çağırdık
const { PrismaClient } = require('@prisma/client'); //Prismayı çağırdık

const app = express();
const prisma = new PrismaClient(); //Prsimayı başlattık 
const port = process.env.PORT || 3000; //Port numarasını .env dosyasından alıyoruz, yoksa 3000 kullanırız
const { body, validationResult } = require('express-validator'); //express-validator'ı çağırdık
const SECRET_KEY = process.env.JWT_SECRET; //JWT için gizli anahtar kimse bilmesin
app.use(express.json());


//Register endpoint'ine validation ekleyelim
app.post('/register', [
    //Kuralları tanımlıyoruz
    body('email').isEmail().withMessage('Geçerli bir email adresi giriniz.'),
    body('password').isLength({ min: 6 }).withMessage('Şifre en az 6 karakter olmalıdır.'),
], async (req, res) => {

    console.log("kayıt isteği geldi", req.body); //Kayıt isteği geldiğinde body'yi konsola yazdırıyoruz

    //Hataları kontrol ediyoruz
    const errors = validationResult(req);
    if (!errors.isEmpty()) {
        //Hata dizisindeki ilk hatanın mesajını alıyoruz
        const firstError = errors.array()[0].msg;
        console.log("Validation Hatası:", firstError); //Hata mesajını konsola yazdırıyoruz

        // Frontend'e 'message' anahtarıyla temiz bir metin gönderiyoruz
        return res.status(400).json({ message: firstError });
    }

    //Validation başarılıysa, email ve password'ü alıyoruz
    const { email, password } = req.body;

    //Eğer validation başarılıysa, normal kaydolma işlemini yapıyoruz
    //Kaydolma endpoint'i 
    try {
        console.log("Prisma işlemi başlıyor...");
        const hashedPassword = await bcrypt.hash(password, 10); //Şifreyi hash'ledik         
        const user = await prisma.user.create({
            data: {
                email: email,
                password: hashedPassword
            }

        });
        console.log("Kullanıcı oluşturuldu:", user.email);
        res.status(201).json({ message: "Kullanıcı başarıyla kaydedildi", userId: user.id });
    } catch (error) {
        console.error("Prisma Hatası:", error);
        res.status(500).json({ error: "Kullanıcı kaydedilirken bir hata oluştu." });
    }
});





//Giriş endpoint'i
app.post('/login', async (req, res) => {
    const { email, password } = req.body;
    try {
        const user = await prisma.user.findUnique({ where: { email } });

        //Kullanıcı var mı kontrolü
        if (!user) return res.status(404).json({ message: "Kullanıcı bulunamadı." });

        const validPassword = await bcrypt.compare(password, user.password);
        
        //Şifre doğrulama
        if (!validPassword) return res.status(401).json({ message: "Geçersiz şifre." });

        //Her şey yolundaysa, JWT token'ı oluşturuyoruz
        const token = jwt.sign({ userId: user.id }, SECRET_KEY, { expiresIn: '1h' });
        res.status(200).json({ token });
    }
    catch (error) {
        console.error("LOGIN HATASI DETAYI:", error);
        res.status(500).json({ message: "Sunucu tarafında bir arıza var." });
    }
});

//Güvenlik Görevlisi (Middleware)
const authenticateToken = (req, res, next) => {
    //Başlıktan (Header) token'ı çekiyoruz
    const authHeader = req.headers['authorization'];
    const token = authHeader && authHeader.split(' ')[1]; //"Bearer TOKEN" formatı için

    if (!token) return res.status(401).json({ error: "Giriş kartın yok içeri giremezsin!" });

    jwt.verify(token, SECRET_KEY, (err, user) => {
        if (err) return res.status(403).json({ error: "Giriş kartın geçersiz veya süresi dolmuş!" });

        //Kart geçerliyse, içindeki userId bilgisini isteğe (req) ekle ki sonra kullanalım
        req.user = user;
        next(); //Devam et
    });
};

// 1. Sadece giriş yapan kullanıcının kendi oyunlarını listele
app.get('/games', authenticateToken, async (req, res) => {
    const loggedInUserId = req.user.userId; //Güvenlik görevlisinden userId'yi alıyoruz
    try {
        const myGames = await prisma.game.findMany(
            {
                where: { userId: loggedInUserId }  //Sadece giriş yapan kullanıcının oyunlarını getir
            }
        );
        res.json(myGames);
    } catch (error) {
        res.status(500).json({ error: "Oyunlar getirilirken bir hata oluştu." });
    }
});

//2. Adım Yeni oyun ekleme (Veritabanına kaydeder)
app.post('/games', authenticateToken, async (req, res) => {
    const { name, genre } = req.body;
    const userId = req.user.userId; //Güvenlik görevlisinden userId'yi alıyoruz
    try {
        const newGame = await prisma.game.create({
            data: {
                name: name,
                genre: genre,
                userId: userId //Oyunu otomatik olarak artık giriş yapan kullanıcıya bağladık
            }
        });
        res.status(201).json({ message: "Veritabanına yeni oyun eklendi", game: newGame });
    } catch (error) {
        res.status(500).json({ error: "Yeni oyun eklenirken bir hata oluştu." });
    }
});

//OYUN SİL (Sadece sahibi silebilir)
app.delete('/games/:id', authenticateToken, async (req, res) => {
    const gameId = parseInt(req.params.id);
    const loggedInUserId = req.user.userId;

    try {
        // Önce kontrol: Bu oyun gerçekten bu kullanıcıya mı ait?
        const game = await prisma.game.findUnique({ where: { id: gameId } });

        if (!game) return res.status(404).json({ error: "Oyun bulunamadı." });

        if (game.userId !== loggedInUserId) {
            return res.status(403).json({ error: "Hop hemşerim! Başkasının oyununu silemezsin." });
        }
        await prisma.game.delete({ where: { id: gameId } });
        res.json({ message: "Oyun başarıyla silindi." });
    }
    catch (error) {
        res.status(500).json({ error: "Silme işlemi sırasında bir hata oluştu." });
    }
});

//OYUN GÜNCELLE (Sadece sahibi güncelleyebilir)
app.put('/games/:id', authenticateToken, async (req, res) => {

    const gameId = parseInt(req.params.id);
    const loggedInUserId = req.user.userId;
    const { name, genre } = req.body;

    try {
        // Hem ID hem de userId kontrolünü tek sorguda yapabiliriz:
        const updateGame = await prisma.game.updateMany({
            where: {
                id: gameId,
                userId: loggedInUserId
            },
            data: {
                name, genre
            }
        });
        if (updateGame.count === 0) {
            return res.status(403).json({ error: "Güncelleme yetkin yok veya oyun bulunamadı!" });
        }
        res.json({ message: "Oyun bilgileri tazelendi!" });
    } catch (error) {
        res.status(500).json({ error: "Güncelleme başarısız!" });
    }
});

// Sunucuyu başlat
app.listen(port, () => {
    console.log(`Sunucu http://localhost:${port} adresinde çalışıyor`);
});