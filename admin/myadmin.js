var {MongoClient,ObjectId} = require('mongodb');
var mongoserver = new MongoClient("mongodb+srv://sherry:RF8vs8ZmcXTiwms@shcluster.o39fd4q.mongodb.net/");
var db = mongoserver.db('Eproject')
var users = db.collection('users')
var booths = db.collection('booths')
var exhibitors = db.collection('exhibitors')
var expo_registrations = db.collection('expo_registrations')
var feedbacks = db.collection('feedbacks')
var expos = db.collection('expos')
var messages = db.collection('messages')
var notifications = db.collection('notifications')
var presenters = db.collection('presenters')
var sessions = db.collection('sessions')

var express = require('express')
var router = express.Router()
var bcrypt = require('bcrypt');

router.post('/addexpo', async (req, res) => {

    const STATUSES = ['draft', 'published', 'ongoing', 'completed', 'cancelled'];
    var data = req.body;

    var title = data.title;
    var description = data.description;
    var theme = data.theme;
    var category = data.category;
    var banner = data.banner;
    var floorPlanImage = data.floorPlanImage;
    var venue = data.venue;
    var startDate = new Date(data.startDate);
    var endDate = new Date(data.endDate);
    var registrationDeadline = new Date(data.registrationDeadline);
    var status = data.status || 'draft';
    var capacity = data.capacity;
    var ticketPrice = data.ticketPrice || 0;

    var check = await db.collection('expos').findOne({
        "title": title
    });

    if (check) {
        res.json({ "message": "Expo Already Exist" });
    }
    else {

        if (!title || !description) {
            return res.json({ "message": "Title and Description required" });
        }

        if (!data.startDate || !data.endDate || isNaN(startDate) || isNaN(endDate) || endDate < startDate) {
            return res.json({ "message": "Invalid Dates" });
        }

        if (!STATUSES.includes(status)) {
            return res.json({ "message": "Invalid Status" });
        }

        if (capacity != null && capacity < 0 || ticketPrice < 0) {
            return res.json({ "message": "Invalid Capacity or Ticket Price" });
        }

        var query = await db.collection('expos').insertOne({

            "title": title,
            "description": description,
            "theme": theme,
            "category": category,
            "banner": banner,
            "floorPlanImage": floorPlanImage,
            "venue": venue,
            "startDate": startDate,
            "endDate": endDate,
            "registrationDeadline": registrationDeadline,
            "status": status,
            "capacity": capacity,
            "ticketPrice": ticketPrice,
            "createdBy": req.user._id,
            "createdAt": new Date()

        });

        res.json({
            "message": "Expo Created",
            "data": query
        });
    }

});


router.get('/getexpos', async (req, res) => {

    var data = await db.collection('expos').find().toArray();

    res.json({
        "total": data.length,
        "data": data
    });

});

router.get('/getexpo/:id', async (req, res) => {

    var id = req.params.id;

    var data = await db.collection('expos').findOne({
        "_id": new ObjectId(id)
    });

    if (data) {
        res.json({
            "data": data
        });
    }
    else {
        res.json({
            "message": "Expo Not Found"
        });
    }

});

router.put('/updateexpo/:id', async (req, res) => {

    var id = req.params.id;
    var data = req.body;

    if (data.startDate) {
        data.startDate = new Date(data.startDate);
    }

    if (data.endDate) {
        data.endDate = new Date(data.endDate);
    }

    if (data.registrationDeadline) {
        data.registrationDeadline = new Date(data.registrationDeadline);
    }

    var check = await db.collection('expos').findOne({
        "_id": new ObjectId(id)
    });

    if (check) {

        var update = await db.collection('expos').updateOne(
            { "_id": new ObjectId(id) },
            { $set: data }
        );

        res.json({
            "message": "Expo Updated"
        });

    }
    else {
        res.json({
            "message": "Expo Not Found"
        });
    }

});

router.delete('/deleteexpo/:id', async (req, res) => {

    var id = req.params.id;

    var check = await db.collection('expos').findOne({
        "_id": new ObjectId(id)
    });

    if (check) {

        var exhibitors = await db.collection('exhibitors').countDocuments({
            "expo": new ObjectId(id)
        });

        var registrations = await db.collection('expo_registrations').countDocuments({
            "expo": new ObjectId(id)
        });

        if (exhibitors > 0 || registrations > 0) {

            return res.json({
                "message": "Expo has exhibitors or registrations. Cancel it instead."
            });

        }

        await db.collection('booths').deleteMany({
            "expo": new ObjectId(id)
        });

        await db.collection('sessions').deleteMany({
            "expo": new ObjectId(id)
        });

        await db.collection('expos').deleteOne({
            "_id": new ObjectId(id)
        });

        res.json({
            "message": "Expo Deleted"
        });

    }
    else {

        res.json({
            "message": "Expo Not Found"
        });

    }

});

router.post('/addbooth/:expoId', async (req, res) => {

    var expoId = req.params.expoId;
    var data = req.body;

    var expo = await db.collection('expos').findOne({
        "_id": new ObjectId(expoId)
    });

    if (!expo) {
        return res.json({ "message": "Expo Not Found" });
    }

    var boothNumber = data.boothNumber;
    var hall = data.hall;
    var type = data.type || 'standard';
    var size = data.size;
    var price = data.price;
    var amenities = data.amenities || [];
    var position = data.position || { x: 0, y: 0 };

    var check = await db.collection('booths').findOne({
        "expo": expo._id,
        "boothNumber": boothNumber
    });

    if (check) {
        res.json({ "message": "Booth Already Exist" });
    }
    else {

        if (!boothNumber || price == null || price < 0) {
            return res.json({ "message": "Booth Number and Valid Price Required" });
        }

        if (!['standard', 'premium', 'corner', 'island'].includes(type)) {
            return res.json({ "message": "Invalid Booth Type" });
        }

        var query = await db.collection('booths').insertOne({

            "expo": expo._id,
            "boothNumber": boothNumber,
            "hall": hall,
            "type": type,
            "size": size,
            "price": price,
            "amenities": amenities,
            "position": position,
            "status": "available",
            "exhibitor": null,
            "createdAt": new Date()

        });

        res.json({
            "message": "Booth Created",
            "data": query
        });

    }

});

router.get('/getbooths/:expoId', async (req, res) => {

    var expoId = req.params.expoId;

    var expo = await db.collection('expos').findOne({
        "_id": new ObjectId(expoId)
    });

    if (!expo) {
        return res.json({ "message": "Expo Not Found" });
    }

    var data = await db.collection('booths').find({
        "expo": expo._id
    }).toArray();

    res.json({
        "count": data.length,
        "data": data
    });

});

router.put('/updatebooth/:id', async (req, res) => {

    var id = req.params.id;
    var data = req.body;

    var booth = await db.collection('booths').findOne({
        "_id": new ObjectId(id)
    });

    if (booth) {

        var boothNumber = data.boothNumber || booth.boothNumber;
        var type = data.type || booth.type;
        var price = data.price !== undefined ? data.price : booth.price;

        if (!boothNumber || price == null || price < 0) {
            return res.json({ "message": "Invalid Booth Number or Price" });
        }

        if (!['standard', 'premium', 'corner', 'island'].includes(type)) {
            return res.json({ "message": "Invalid Booth Type" });
        }

        if (data.status !== undefined) {

            if (!['available', 'reserved', 'blocked'].includes(data.status)) {
                return res.json({ "message": "Invalid Booth Status" });
            }

            if (booth.status === 'assigned') {
                return res.json({ "message": "Assigned Booth Cannot Be Updated" });
            }

        }

        var check = await db.collection('booths').findOne({
            "expo": booth.expo,
            "boothNumber": boothNumber,
            "_id": { $ne: booth._id }
        });

        if (check) {
            return res.json({ "message": "Booth Number Already Exist" });
        }

        var updateData = {
            "boothNumber": boothNumber,
            "hall": data.hall !== undefined ? data.hall : booth.hall,
            "type": type,
            "size": data.size !== undefined ? data.size : booth.size,
            "price": price,
            "amenities": data.amenities !== undefined ? data.amenities : booth.amenities,
            "position": data.position !== undefined ? data.position : booth.position,
            "updatedAt": new Date()
        };

        if (data.status !== undefined) {
            updateData.status = data.status;
        }

        var update = await db.collection('booths').updateOne(
            { "_id": new ObjectId(id) },
            { $set: updateData }
        );

        res.json({ "message": "Booth Updated" });

    }
    else {
        res.json({ "message": "Booth Not Found" });
    }

});

router.delete('/deletebooth/:id', async (req, res) => {

    var id = req.params.id;

    var check = await db.collection('booths').findOne({
        "_id": new ObjectId(id)
    });

    if (check) {

        if (check.status === 'assigned') {
            return res.json({
                "message": "Booth Is Assigned To Exhibitor"
            });
        }

        var del = await db.collection('booths').deleteOne({
            "_id": new ObjectId(id)
        });

        res.json({
            "message": "Booth Deleted"
        });

    }
    else {
        res.json({
            "message": "Booth Not Found"
        });
    }

});

router.put('/assignbooth/:id', async (req, res) => {

    var id = req.params.id;
    var data = req.body;

    var booth = await db.collection('booths').findOne({
        "_id": new ObjectId(id)
    });

    if (!booth) {
        return res.json({ "message": "Booth Not Found" });
    }

    var exhibitor = await db.collection('exhibitors').findOne({
        "_id": new ObjectId(data.exhibitorId)
    });

    if (!exhibitor) {
        return res.json({ "message": "Exhibitor Not Found" });
    }

    if (exhibitor.status !== 'approved') {
        return res.json({ "message": "Exhibitor Not Approved" });
    }

    if (String(exhibitor.expo) !== String(booth.expo)) {
        return res.json({ "message": "Different Expo" });
    }

    if (exhibitor.booth) {
        return res.json({ "message": "Exhibitor Already Has A Booth" });
    }

    if (!['available', 'reserved'].includes(booth.status) || booth.exhibitor) {
        return res.json({ "message": "Booth Not Available" });
    }

    var update = await db.collection('booths').updateOne(
        { "_id": new ObjectId(id) },
        {
            $set: {
                "status": "assigned",
                "exhibitor": exhibitor._id,
                "assignedAt": new Date()
            }
        }
    );

    await db.collection('exhibitors').updateOne(
        { "_id": exhibitor._id },
        {
            $set: {
                "booth": booth._id
            }
        }
    );
    res.json({
        "message": "Booth Assigned Successfully"
    });

});

router.get('/getapplications', async (req, res) => {

    var data = await db.collection('exhibitors').find().toArray();

    res.json({
        "total": data.length,
        "data": data
    });

});

router.get('/getapplication/:id', async (req, res) => {

    var id = req.params.id;

    var exhibitor = await db.collection('exhibitors').findOne({
        "_id": new ObjectId(id)
    });

    if (exhibitor) {

        var user = await db.collection('users').findOne({
            "_id": exhibitor.user
        });

        var expo = await db.collection('expos').findOne({
            "_id": exhibitor.expo
        });

        var booth = null;

        if (exhibitor.booth) {
            booth = await db.collection('booths').findOne({
                "_id": exhibitor.booth
            });
        }

        res.json({
            "exhibitor": exhibitor,
            "user": user,
            "expo": expo,
            "booth": booth
        });

    }
    else {
        res.json({
            "message": "Application Not Found"
        });
    }

});

router.put('/approveapplication/:id', async (req, res) => {

    var id = req.params.id;

    var exhibitor = await db.collection('exhibitors').findOne({
        "_id": new ObjectId(id)
    });

    if (exhibitor) {

        if (exhibitor.status !== 'pending') {
            return res.json({
                "message": "Application Already Reviewed"
            });
        }

        var update = await db.collection('exhibitors').updateOne(
            {
                "_id": new ObjectId(id),
                "status": "pending"
            },
            {
                $set: {
                    "status": "approved",
                    "reviewedBy": req.user._id,
                    "reviewedAt": new Date()
                }
            }
        );

        if (update.modifiedCount > 0) {

            

            res.json({
                "message": "Application Approved"
            });

        }
        else {
            res.json({
                "message": "Application Already Reviewed"
            });
        }

    }
    else {
        res.json({
            "message": "Exhibitor Not Found"
        });
    }

});

router.put('/rejectapplication/:id', async (req, res) => {

    var id = req.params.id;
    var data = req.body;

    var reason = data.reason;

    if (!reason || reason.trim().length < 5) {
        return res.json({
            "message": "Rejection Reason Required (Minimum 5 Characters)"
        });
    }

    var exhibitor = await db.collection('exhibitors').findOne({
        "_id": new ObjectId(id)
    });

    if (exhibitor) {

        if (exhibitor.status !== 'pending') {
            return res.json({
                "message": "Application Already Reviewed"
            });
        }

        var update = await db.collection('exhibitors').updateOne(
            {
                "_id": new ObjectId(id),
                "status": "pending"
            },
            {
                $set: {
                    "status": "rejected",
                    "rejectionReason": reason,
                    "reviewedBy": req.user._id,
                    "reviewedAt": new Date()
                }
            }
        );

        if (update.modifiedCount > 0) {

            

            res.json({
                "message": "Application Rejected"
            });

        }
        else {
            res.json({
                "message": "Application Already Reviewed"
            });
        }

    }
    else {
        res.json({
            "message": "Exhibitor Not Found"
        });
    }

});

router.post('/addpresenter', async (req, res) => {
    var data = req.body;

    var name = data.name;
    var designation = data.designation;
    var company = data.company;
    var bio = data.bio;
    var photo = data.photo;
    var email = data.email;

    var check = await db.collection('presenters').findOne({
        email: email
    });

    if (check) {
        res.json({ message: "Presenter already exists" });
    }
    else {
        var result = await db.collection('presenters').insertOne({
            name: name,
            designation: designation,
            company: company,
            bio: bio,
            photo: photo,
            email: email
        });

        res.json(result);
    }
});

router.get('/getpresenters', async (req, res) => {
    var data = await db.collection('presenters').find().toArray();

    res.json(data);
});

router.put('/updatepresenter/:id', async (req, res) => {
    var id = req.params.id;
    var data = req.body;

    if (!ObjectId.isValid(id)) {
        return res.json({ message: "Invalid ID" });
    }

    var check = await db.collection('presenters').findOne({
        _id: new ObjectId(id)
    });

    if (check) {
        var update = await db.collection('presenters').updateOne(
            { _id: new ObjectId(id) },
            {
                $set: {
                    name: data.name || check.name,
                    designation: data.designation || check.designation,
                    company: data.company || check.company,
                    bio: data.bio || check.bio,
                    photo: data.photo || check.photo,
                    email: data.email || check.email
                }
            }
        );

        res.json({ message: "Presenter updated" });
    }
    else {
        res.json({ message: "Presenter not found" });
    }
});

router.delete('/deletepresenter/:id', async (req, res) => {
    var id = req.params.id;

    if (!ObjectId.isValid(id)) {
        return res.json({ message: "Invalid ID" });
    }

    var check = await db.collection('presenters').findOne({
        _id: new ObjectId(id)
    });

    if (check) {
        var session = await db.collection('sessions').findOne({
            presenters: new ObjectId(id)
        });

        if (session) {
            res.json({ message: "Presenter is used in sessions" });
        }
        else {
            await db.collection('presenters').deleteOne({
                _id: new ObjectId(id)
            });

            res.json({ message: "Presenter deleted" });
        }
    }
    else {
        res.json({ message: "Presenter not found" });
    }
});

router.post('/addsession/:expoId', async (req, res) => {
    var expoId = req.params.expoId;
    var data = req.body;

    if (!ObjectId.isValid(expoId)) {
        return res.json({ message: "Invalid Expo ID" });
    }

    var expo = await db.collection('expos').findOne({
        _id: new ObjectId(expoId)
    });

    if (!expo) {
        return res.json({ message: "Expo not found" });
    }

    if (!data.title || !data.startTime || !data.endTime) {
        return res.json({ message: "Title, Start Time and End Time required" });
    }

    if (new Date(data.endTime) <= new Date(data.startTime)) {
        return res.json({ message: "End time must be after start time" });
    }

    var result = await db.collection('sessions').insertOne({
        title: data.title,
        topic: data.topic,
        description: data.description,
        type: data.type || "seminar",
        presenters: data.presenters || [],
        hall: data.hall,
        startTime: new Date(data.startTime),
        endTime: new Date(data.endTime),
        capacity: data.capacity,
        status: data.status || "scheduled",
        expo: expo._id,
        registeredCount: 0,
        createdAt: new Date()
    });

    res.json({ message: "Session added", result });
});

router.get('/getsessions/:expoId', async (req, res) => {
    var expoId = req.params.expoId;

    if (!ObjectId.isValid(expoId)) {
        return res.json({ message: "Invalid Expo ID" });
    }

    var expo = await db.collection('expos').findOne({
        _id: new ObjectId(expoId)
    });

    if (!expo) {
        return res.json({ message: "Expo not found" });
    }

    var data = await db.collection('sessions').find({
        expo: expo._id
    }).sort({ startTime: 1 }).toArray();

    res.json(data);
});

router.delete('/deletesession/:id', async (req, res) => {
    var id = req.params.id;

    if (!ObjectId.isValid(id)) {
        return res.json({ message: "Invalid ID" });
    }

    var check = await db.collection('sessions').findOne({
        _id: new ObjectId(id)
    });

    if (!check) {
        return res.json({ message: "Session not found" });
    }

    var registration = await db.collection('expo_registrations').findOne({
        session: new ObjectId(id)
    });

    if (registration) {
        return res.json({
            message: "Session has registrations. Cancel it instead."
        });
    }

    await db.collection('sessions').deleteOne({
        _id: new ObjectId(id)
    });

    res.json({ message: "Session deleted" });
});


router.get('/overview', async (req, res) => {

    var users = await db.collection('users').countDocuments();
    var exhibitors = await db.collection('exhibitors').countDocuments();
    var booths = await db.collection('booths').countDocuments();
    var expos = await db.collection('expos').countDocuments();
    var sessions = await db.collection('sessions').countDocuments();
    var registrations = await db.collection('expo_registrations').countDocuments();
    var feedback = await db.collection('feedbacks').countDocuments({
        status: 'pending'
    });

    res.json({
        users,
        exhibitors,
        booths,
        expos,
        sessions,
        registrations,
        pendingFeedback: feedback
    });
});

router.get('/attendees', async (req, res) => {

    var data = await db.collection('expo_registrations').find().toArray();

    var total = data.length;
    var registered = 0;
    var cancelled = 0;
    var attended = 0;
    var bookmarked = 0;

    data.forEach((item) => {
        if (item.status == 'registered') registered++;
        if (item.status == 'cancelled') cancelled++;
        if (item.checkedIn == true) attended++;
        if (item.bookmarked == true) bookmarked++;
    });

    res.json({
        total,
        registered,
        cancelled,
        attended,
        bookmarked
    });
});

router.get('/booths', async (req, res) => {

    var data = await db.collection('booths').find().toArray();

    var total = data.length;
    var assigned = 0;
    var available = 0;
    var revenue = 0;

    data.forEach((item) => {
        if (item.status == 'assigned') {
            assigned++;
            revenue += item.price || 0;
        }

        if (item.status == 'available') {
            available++;
        }
    });

    var occupancyRate = total
        ? Math.round((assigned / total) * 100)
        : 0;

    res.json({
        total,
        assigned,
        available,
        occupancyRate,
        revenue
    });
});

router.get('/sessions', async (req, res) => {

    var data = await db.collection('expo_registrations').aggregate([
        {
            $match: {
                session: { $ne: null },
                status: { $ne: 'cancelled' }
            }
        },
        {
            $group: {
                _id: '$session',
                registrations: { $sum: 1 },
                attended: {
                    $sum: {
                        $cond: ['$checkedIn', 1, 0]
                    }
                },
                bookmarks: {
                    $sum: {
                        $cond: ['$bookmarked', 1, 0]
                    }
                }
            }
        },
        { $sort: { registrations: -1 } },
        { $limit: 10 },
        {
            $lookup: {
                from: 'sessions',
                localField: '_id',
                foreignField: '_id',
                as: 'session'
            }
        },
        { $unwind: '$session' },
        {
            $project: {
                _id: 0,
                title: '$session.title',
                type: '$session.type',
                registrations: 1,
                attended: 1,
                bookmarks: 1
            }
        }
    ]).toArray();

    res.json({
        count: data.length,
        data
    });
});

router.get('/getmessages', async (req, res) => {

    var data = await db.collection('messages').find({
        receiver: req.user._id
    }).sort({ createdAt: -1 }).toArray();

    res.json(data);
});

router.post('/replymessage/:exhibitorId', async (req, res) => {

    var id = req.params.exhibitorId;
    var data = req.body;

    if (!ObjectId.isValid(id)) {
        return res.json({ message: "Invalid ID" });
    }

    var exhibitor = await db.collection('exhibitors').findOne({
        _id: new ObjectId(id)
    });

    if (!exhibitor) {
        return res.json({ message: "Exhibitor not found" });
    }

    var message = {
        sender: req.user._id,
        receiver: exhibitor.user,
        subject: data.subject,
        content: data.content,
        isRead: false,
        createdAt: new Date()
    };

    await db.collection('messages').insertOne(message);

    res.json({ message: "Reply sent" });
});

module.exports = router;