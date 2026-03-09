var express = require("express");
var router = express.Router();
let bcrypt = require('bcrypt')
let { userPostValidation, validateResult } =
  require('../utils/validationHandler')
let { checkLogin, checkRole } = require('../utils/authHandler')
let userController = require("../controllers/users");
let userModel = require("../schemas/users");


// GET ALL USERS - chỉ ADMIN
router.get("/", checkLogin, checkRole("ADMIN"), async function (req, res, next) {
  let result = await userController.getAllUser();
  res.send(result)
});

// GET USER BY ID - ADMIN và MODERATOR
router.get("/:id", checkLogin, checkRole("ADMIN", "MODERATOR"), async function (req, res, next) {
  try {
    let result = await userController.FindByID(req.params.id)
    if (result) {
      res.send(result);
    }
    else {
      res.status(404).send({ message: "id not found" });
    }
  } catch (error) {
    res.status(404).send({ message: "id not found" });
  }
});

// CREATE USER - chỉ ADMIN
router.post("/", checkLogin, checkRole("ADMIN"), userPostValidation, validateResult,
  async function (req, res, next) {
    try {
      let newItem = await userController.CreateAnUser(
        req.body.username,
        req.body.password,
        req.body.email,
        req.body.role,
        "", "",
        false
      )
      // populate cho đẹp
      let saved = await userController.FindByID(newItem._id);
      res.send(saved);
    } catch (err) {
      res.status(400).send({ message: err.message });
    }
  });

// UPDATE USER - ADMIN và MODERATOR
router.put("/:id", checkLogin, checkRole("ADMIN", "MODERATOR"), async function (req, res, next) {
  try {
    let id = req.params.id;
    let updatedItem = await userModel.findOne({ _id: id, isDeleted: false })
    if (!updatedItem) return res.status(404).send({ message: "id not found" });
    
    // Không cho phép cập nhật password qua endpoint này
    let keys = Object.keys(req.body);
    for (const key of keys) {
      if (key !== 'password') { // Bỏ qua trường password
        updatedItem[key] = req.body[key];
      }
    }
    await updatedItem.save();
    let populated = await userModel
      .findById(updatedItem._id).populate({ path: 'role', select: 'name' })
    res.send(populated);
  } catch (err) {
    res.status(400).send({ message: err.message });
  }
});

// DELETE USER - chỉ ADMIN
router.delete("/:id", checkLogin, checkRole("ADMIN"), async function (req, res, next) {
  try {
    let id = req.params.id;
    let updatedItem = await userModel.findByIdAndUpdate(
      id,
      { isDeleted: true },
      { new: true }
    );
    if (!updatedItem) {
      return res.status(404).send({ message: "id not found" });
    }
    res.send(updatedItem);
  } catch (err) {
    res.status(400).send({ message: err.message });
  }
});

module.exports = router;