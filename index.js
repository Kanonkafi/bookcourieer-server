
require("dotenv").config();
const express = require("express");
const cors = require("cors");
const { MongoClient, ServerApiVersion, ObjectId } = require("mongodb");
const admin = require("firebase-admin");

// ======================================================
// STRIPE SDK IMPORT ও ইনিশিয়ালাইজেশন 
// ======================================================
const stripe = require("stripe")(process.env.STRIPE_SECRET_KEY); 

const port = process.env.PORT || 3000; 

// Firebase Admin Init
// Note: FB_SERVICE_KEY অবশ্যই Base64 এনকোডেড হতে হবে।
const decoded = Buffer.from(process.env.FB_SERVICE_KEY, "base64").toString("utf-8");
const serviceAccount = JSON.parse(decoded);

admin.initializeApp({
  credential: admin.credential.cert(serviceAccount),
});

const app = express();

// Middlewares
app.use(
  cors({
    origin: process.env.CLIENT_DOMAIN || 'http://localhost:5173',
    credentials: true,
    optionSuccessStatus: 200,
  })
);
app.use(express.json());

// ======================================================
// JWT Middleware (Firebase Admin দ্বারা ভেরিফাই)
// ======================================================
const verifyJWT = async (req, res, next) => {
  const token = req?.headers?.authorization?.split(" ")[1];
  if (!token) return res.status(401).send({ message: "Unauthorized Access! No token provided." });

  try {
    const decoded = await admin.auth().verifyIdToken(token);
    req.tokenEmail = decoded.email;
    next();
  } catch (err) {
    return res.status(401).send({ message: "Unauthorized Access! Invalid token.", err });
  }
};

// ======================================================
// AUTHORIZATION MIDDLEWARE (রোল চেক)
// ======================================================
let usersCollection; 
const verifyAdmin = async (req, res, next) => {
  const email = req.tokenEmail;
  const user = await usersCollection.findOne({ email });
  if (user?.role !== 'admin') {
    return res.status(403).send({ message: 'Forbidden: Requires Admin role' });
  }
  next();
};

const verifyLibrarian = async (req, res, next) => {
  const email = req.tokenEmail;
  const user = await usersCollection.findOne({ email });
  if (user?.role !== 'librarian' && user?.role !== 'admin') {
    return res.status(403).send({ message: 'Forbidden: Requires Librarian or Admin role' });
  }
  next();
};


// MongoDB
const client = new MongoClient(process.env.MONGODB_URI, {
  serverApi: {
    version: ServerApiVersion.v1,
    strict: true,
    deprecationErrors: true,
  },
});

let booksCollection;
let ordersCollection;

async function run() {
  try {
    const db = client.db("booksDB");
    booksCollection = db.collection("books");
    ordersCollection = db.collection("orders");
    usersCollection = db.collection("users");
    
    // ======================================================
    // USER ROUTES
    // ======================================================
    
    // PUT USER (ইউজার সেভ বা আপডেট)
    app.put("/user", async (req, res) => {
      const user = req.body;
      const query = { email: user.email };
      
      const options = { upsert: true };
      
      const updateDoc = {
        $set: {
          name: user.name,
          email: user.email,
          ...(user.role ? { role: user.role } : { role: 'user' }), 
          timestamp: new Date(),
        },
      };
      
      const result = await usersCollection.updateOne(query, updateDoc, options);
      
      res.send(result);
    });

    // GET USER ROLE (রোল চেকিং হুকের জন্য)
    app.get('/user/role/:email', verifyJWT, async (req, res) => {
      const email = req.params.email;
      
      if (req.tokenEmail !== email) {
        return res.status(403).send({ message: 'Forbidden access' });
      }

      const query = { email: email };
      const user = await usersCollection.findOne(query); 

      if (!user) {
        return res.send({ role: 'user' }); 
      }

      res.send({ role: user.role || 'user' }); 
    });

    // ======================================================
    // ADMIN ROUTES
    // ======================================================

    // GET ALL USERS (অ্যাডমিন প্যানেলের জন্য)
    app.get("/users", verifyJWT, verifyAdmin, async (req, res) => {
      const result = await usersCollection.find().toArray();
      res.send(result);
    });

    // PATCH USER ROLE (অ্যাডমিন রোল আপডেট)
    app.patch("/user/role/:id", verifyJWT, verifyAdmin, async (req, res) => {
      const id = req.params.id;
      const { newRole } = req.body;
      
      if (!['user', 'librarian', 'admin'].includes(newRole)) {
        return res.status(400).send({ message: 'Invalid role provided' });
      }

      const targetUser = await usersCollection.findOne({ _id: new ObjectId(id) });
      if (targetUser.email === req.tokenEmail && newRole !== 'admin') {
        return res.status(403).send({ message: 'Admin cannot demote themselves.' });
      }
      
      const query = { _id: new ObjectId(id) };
      const updateDoc = { $set: { role: newRole } };
      
      const result = await usersCollection.updateOne(query, updateDoc);
      
      res.send(result);
    });

    // 📚 GET /admin/manage-books: সব বই লোড করা
    app.get("/admin/manage-books", verifyJWT, verifyAdmin, async (req, res) => {
      try {
        // 'booksCollection' থেকে সব ডেটা নিয়ে আসা
        const books = await booksCollection.find().toArray(); 
        res.send(books);
      } catch (error) {
        console.error("Error fetching all books for admin:", error);
        res.status(500).send({ message: "Failed to fetch books." });
      }
    });

    // 🔄 PATCH /admin/books/status/:id: বইয়ের স্ট্যাটাস আপডেট (Publish/Unpublish)
    app.patch("/admin/books/status/:id", verifyJWT, verifyAdmin, async (req, res) => {
      const bookId = req.params.id;
      const { status } = req.body;
      const bookObjectId = new ObjectId(bookId);

      // নিশ্চিত করা যে স্ট্যাটাস ভ্যালিড
      if (status !== 'published' && status !== 'unpublished') {
        return res.status(400).send({ message: "Invalid status value." });
      }

      try {
        const result = await booksCollection.updateOne(
          { _id: bookObjectId },
          { $set: { status: status } }
        );

        res.send(result);

      } catch (error) {
        console.error("Error updating book status:", error);
        res.status(500).send({ message: "Failed to update book status." });
      }
    });
    
    // 🗑️ DELETE /admin/books/:id: বই ডিলিট (ট্রানজেকশনাল)
    app.delete("/admin/books/:id", verifyJWT, verifyAdmin, async (req, res) => {
      const bookId = req.params.id;
      const bookObjectId = new ObjectId(bookId);
      
      const session = client.startSession();
      session.startTransaction();

      try {
        // 1. সেই বইয়ের সব অর্ডার ডিলিট করা
        // আমরা ধরে নিচ্ছি ordersCollection-এ 'bookId' নামে স্ট্রিং হিসেবে বইয়ের আইডি সেভ করা আছে।
        const deleteOrdersResult = await ordersCollection.deleteMany(
          { bookId: bookId }, 
          { session }
        );
        
        // 2. বইটিকে booksCollection থেকে ডিলিট করা
        const deleteBookResult = await booksCollection.deleteOne(
          { _id: bookObjectId }, 
          { session }
        );

        if (deleteBookResult.deletedCount === 0) {
          await session.abortTransaction();
          return res.status(404).send({ message: "Book not found." });
        }

        await session.commitTransaction();
        
        res.send({ 
          deletedBookCount: deleteBookResult.deletedCount, 
          deletedOrdersCount: deleteOrdersResult.deletedCount,
          message: "Book and associated orders deleted successfully."
        });

      } catch (transactionError) {
        await session.abortTransaction();
        console.error("Error deleting book and orders:", transactionError);
        res.status(500).send({ message: "Failed to delete book and associated data." });
      } finally {
        session.endSession();
      }
    });


    // ======================================================
    // LIBRARIAN & USER BOOK MANAGEMENT (বাকিগুলি)
    // ======================================================
    
    // POST NEW BOOK (LIBRARIAN)
    app.post("/books", verifyJWT, verifyLibrarian, async (req, res) => {
      const bookData = req.body;
      bookData.createdAt = new Date();
      bookData.seller.email = req.tokenEmail;
      // নতুন বই ডিফল্টভাবে 'unpublished' বা 'pending' স্ট্যাটাসে রাখা উচিত
      // যদি অ্যাডমিন কর্তৃক পাবলিশ করার নিয়ম থাকে।
      if (!bookData.status) {
        bookData.status = 'unpublished'; 
      }
      
      const result = await booksCollection.insertOne(bookData);
      res.send(result);
    });

    // PATCH BOOK (বই আপডেট)
    app.patch("/books/:id", verifyJWT, verifyLibrarian, async (req, res) => {
      const id = req.params.id;
      const updateData = req.body;
      
      delete updateData._id;
      delete updateData.seller;
      
      const query = { _id: new ObjectId(id) };
      
      const book = await booksCollection.findOne(query);
      const user = await usersCollection.findOne({ email: req.tokenEmail });
      
      if (!book) {
        return res.status(404).send({ message: "Book not found." });
      }
      if (book.seller.email !== req.tokenEmail && user.role !== 'admin') {
        return res.status(403).send({ message: 'Forbidden: You are not authorized to update this book.' });
      }

      const updateDoc = {
        $set: {
          ...updateData,
          updatedAt: new Date(),
        },
      };
      
      const result = await booksCollection.updateOne(query, updateDoc);
      res.send(result);
    });

    // GET BOOKS (ALL BOOKS PAGE)
    app.get("/books", async (req, res) => {
      const result = await booksCollection.find({ status: 'published' }).toArray();
      res.send(result);
    });
    
    // GET LATEST BOOKS (HOME PAGE)
    app.get("/latest-books", async (req, res) => {
      const result = await booksCollection.find({ status: 'published' }).sort({ createdAt: -1 }).limit(6).toArray();
      res.send(result);
    });

    // GET SINGLE BOOK (FOR DETAIL & EDIT PAGE)
    app.get("/books/:id", async (req, res) => {
      const id = req.params.id;
      const result = await booksCollection.findOne({ _id: new ObjectId(id) });
      res.send(result);
    });

    // GET INVENTORY FOR LIBRARIAN (MY BOOKS)
    app.get("/my-inventory/:email", verifyJWT, verifyLibrarian, async (req, res) => {
      const email = req.params.email;
      
      if (req.tokenEmail !== email) {
        return res.status(403).send({ message: 'Forbidden access' });
      }

      const result = await booksCollection
        .find({ "seller.email": email })
        .toArray();

      res.send(result);
    });

    // ======================================================
    // ORDER MANAGEMENT (LIBRARIAN & USER)
    // ======================================================

    // GET ORDERS FOR LIBRARIAN (MANAGE-ORDERS)
    app.get("/manage-orders/:email", verifyJWT, verifyLibrarian, async (req, res) => {
      const email = req.params.email;
      
      if (req.tokenEmail !== email) {
        return res.status(403).send({ message: 'Forbidden access' });
      }

      const result = await ordersCollection
        .find({ "seller.email": email })
        .toArray();

      res.send(result);
    });

    // PATCH ORDER STATUS (লাইব্রেরিয়ান কর্তৃক স্ট্যাটাস আপডেট)
    app.patch("/orders/status/:id", verifyJWT, verifyLibrarian, async (req, res) => {
      const id = req.params.id;
      const { status: newStatus } = req.body;
      
      if (!['pending', 'shipped', 'delivered', 'cancelled'].includes(newStatus)) {
        return res.status(400).send({ message: 'Invalid status provided' });
      }

      const query = { _id: new ObjectId(id) };
      
      const order = await ordersCollection.findOne(query);
      
      if (!order) return res.status(404).send({ message: "Order not found." });
      
      if (order.seller.email !== req.tokenEmail) {
        const user = await usersCollection.findOne({ email: req.tokenEmail });
        if (user.role !== 'admin') {
          return res.status(403).send({ message: 'Forbidden: You are not authorized to manage this order.' });
        }
      }

      const updateDoc = {
        $set: {
          status: newStatus,
          updatedAt: new Date(),
        },
      };
      
      const result = await ordersCollection.updateOne(query, updateDoc);

      res.send(result);
    });
    
    // GET MY ORDERS (USER DASHBOARD)
    app.get("/my-orders/:email", verifyJWT, async (req, res) => {
      const email = req.params.email;
      
      if (req.tokenEmail !== email) {
        return res.status(403).send({ message: 'Forbidden access' });
      }

      const result = await ordersCollection.find({ customer: email }).toArray();
      res.send(result);
    });


    // ======================================================
    // 🔑 STRIPE & PAYMENT ROUTES (COMPLETED)
    // ======================================================
    
    // ১. চেকআউট সেশন তৈরি করা
    app.post("/create-checkout-session", verifyJWT, async (req, res) => {
      const { bookId, price, name, customerEmail } = req.body;
      
      // 💰 টাকা থেকে সেন্ট (Cents) এ রূপান্তর করা (Stripe এ পূর্ণসংখ্যা লাগে)
      const rawPriceInCents = Math.round(price * 100); 
      const priceInCents = Math.max(100, rawPriceInCents); // 100 Cents এর নিচে হওয়া উচিত নয়

      // ⛔ অতিরিক্ত চেক: মূল্য 0 বা ঋণাত্মক হলে এরর দেওয়া
      if (!price || price <= 0) {
        return res.status(400).send({ message: "Invalid book price provided." });
      }

      try {
        const session = await stripe.checkout.sessions.create({
          payment_method_types: ["card"],
          line_items: [
            {
              price_data: {
                currency: "bdt", // নিশ্চিত করুন এই মুদ্রাটি Stripe সাপোর্ট করে
                unit_amount: priceInCents, // সংশোধিত মূল্য
                product_data: {
                  name: name,
                },
              },
              quantity: 1,
            },
          ],
          mode: "payment",
          success_url: `${process.env.CLIENT_DOMAIN}/payment-success?session_id={CHECKOUT_SESSION_ID}`,
          cancel_url: `${process.env.CLIENT_DOMAIN}/my-orders`,
          
          metadata: {
            bookId: bookId,
            customer: customerEmail,
          },
        });

        res.send({ url: session.url });

      } catch (error) {
        console.error("Stripe Session Creation Error:", error);
        // Stripe এর সম্পূর্ণ এরর রেসপন্স ক্লায়েন্টকে পাঠানো হচ্ছে
        res.status(500).send({ message: "Failed to create checkout session.", details: error.message });
      }
    });

    // ২. পেমেন্ট সফল হওয়ার পরে অর্ডার ডেটাবেসে যোগ করা
    app.post("/payment-success", async (req, res) => {
      // Note: এই রাউটটি Stripe Checkout Success URL থেকে কল করা হবে
      const { sessionId } = req.body;

      try {
        // Stripe থেকে সেশনের তথ্য পুনরুদ্ধার করা
        const session = await stripe.checkout.sessions.retrieve(sessionId);

        // পেমেন্ট স্ট্যাটাস এবং ট্রানজেকশন আইডি চেক করা
        if (session.payment_status !== "paid" || !session.payment_intent) {
          return res.status(400).send({ message: "Payment was not successful." });
        }
        
        const bookId = session.metadata.bookId;
        const customerEmail = session.metadata.customer;
        const transactionId = session.payment_intent;

        // একই ট্রানজেকশন আইডি দিয়ে অর্ডার ইতোমধ্যে তৈরি হয়েছে কিনা চেক করা
        const existingOrder = await ordersCollection.findOne({ transactionId: transactionId });

        if (existingOrder) {
          return res.send({ 
            message: "Order already processed.",
            transactionId: transactionId,
            orderId: existingOrder._id 
          });
        }
        
        // বইয়ের তথ্য সংগ্রহ করা
        const book = await booksCollection.findOne({ _id: new ObjectId(bookId) });

        if (!book) {
          // বই না পাওয়া গেলে, ইনভেন্টরি আপডেট ছাড়াই অর্ডার যোগ করা
          console.warn(`Book ID ${bookId} not found during order processing.`);
        }

        // ৩. নতুন অর্ডার তৈরি করা
        const orderInfo = {
          bookId: bookId,
          transactionId: transactionId,
          customer: customerEmail,
          // বিক্রেতার ইমেইল (যদি বই পাওয়া না যায়, তবে ডিফল্ট মান)
          seller: book?.seller || { email: "unknown_seller@bookstore.com" }, 
          name: book?.name || "Unknown Book",
          author: book?.author || "Unknown Author",
          category: book?.category || "N/A",
          quantity: 1, 
          price: session.amount_total / 100, // সেন্ট থেকে টাকায় রূপান্তর
          image: book?.image,
          status: "pending", 
          paymentStatus: "paid", 
          createdAt: new Date(),
        };

        const insertResult = await ordersCollection.insertOne(orderInfo);
        
        // ৪. বইয়ের ইনভেন্টরি কমানো (যদি বইটি খুঁজে পাওয়া যায়)
        if (book) {
          await booksCollection.updateOne(
            { _id: new ObjectId(bookId) },
            { $inc: { quantity: -1 } } // স্টক থেকে 1 কমানো
          );
        }

        res.send({
          transactionId: transactionId,
          orderId: insertResult.insertedId,
          message: "Order placed successfully and inventory updated."
        });

      } catch (error) {
        console.error("Payment Success Error:", error);
        res.status(500).send({ message: "Error processing payment success." });
      }
    });


    // DB connected
    await client.db("admin").command({ ping: 1 });
    console.log("Connected to Mongo DB successfully!");
  } finally {}
}

run().catch(console.dir);

app.get("/", (req, res) => {
  res.send("Hello from Books Server!");
});

app.listen(port, () => {
  console.log(`Server running on port ${port}`);
});