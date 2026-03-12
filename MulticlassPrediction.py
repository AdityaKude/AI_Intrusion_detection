#!/usr/bin/env python
# coding: utf-8

# In[ ]:


# importing required libraries
import numpy as np
import pandas as pd
import pickle # saving and loading trained model
from os import path

# importing required libraries for normalizing data
from sklearn import preprocessing
from sklearn.preprocessing import (StandardScaler, OrdinalEncoder,LabelEncoder, MinMaxScaler, OneHotEncoder)
from sklearn.preprocessing import Normalizer, MaxAbsScaler , RobustScaler, PowerTransformer

import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
import seaborn as sns

from sklearn import metrics
from sklearn.metrics import accuracy_score # for calculating accuracy of model
from sklearn.model_selection import train_test_split # for splitting the dataset for training and testing
from sklearn.metrics import classification_report # for generating a classification report of model

from sklearn.metrics import precision_score
from sklearn.metrics import recall_score
from sklearn.metrics import f1_score

from sklearn.metrics import roc_auc_score
from sklearn.metrics import roc_curve, auc

import tensorflow as tf
from tensorflow.keras.utils import to_categorical

from tensorflow.keras.layers import Dense, Conv1D, MaxPool1D, Flatten, Dropout # importing dense layer
from tensorflow.keras.models import Sequential #importing Sequential layer
from tensorflow.keras.layers import Input
from tensorflow.keras.models import Model
# representation of model layers
from tensorflow.keras.utils import plot_model


# In[ ]:


features=["duration","protocol_type","service","flag","src_bytes","dst_bytes","land","wrong_fragment","urgent","hot",
          "num_failed_logins","logged_in","num_compromised","root_shell","su_attempted","num_root","num_file_creations","num_shells",
          "num_access_files","num_outbound_cmds","is_host_login","is_guest_login","count","srv_count","serror_rate","srv_serror_rate",
          "rerror_rate","srv_rerror_rate","same_srv_rate","diff_srv_rate","srv_diff_host_rate","dst_host_count","dst_host_srv_count", 
          "dst_host_same_srv_rate","dst_host_diff_srv_rate","dst_host_same_src_port_rate","dst_host_srv_diff_host_rate","dst_host_serror_rate",
          "dst_host_srv_serror_rate","dst_host_rerror_rate","dst_host_srv_rerror_rate","label","difficulty"]


# In[ ]:


train='nsl-kdd/KDDTrain+.txt'
test='nsl-kdd/KDDTest+.txt'
test21='nsl-kdd/KDDTest-21.txt'
train_data=pd.read_csv(train,names=features)
train_data


# In[ ]:


train_data.drop(['difficulty'],axis=1,inplace=True)


# In[ ]:


test_data = pd.read_csv(test,names=features)
test_data.drop(['difficulty'],axis=1,inplace=True)


# In[ ]:


train_data['label'].value_counts()


# In[ ]:


def change_label(df):
  df['label'] = df['label'].replace(['apache2','back','land','neptune','mailbomb','pod','processtable','smurf','teardrop','udpstorm','worm'],'Dos')
  df['label'] = df['label'].replace(['ftp_write','guess_passwd','httptunnel','imap','multihop','named','phf','sendmail','snmpgetattack','snmpguess','spy','warezclient','warezmaster','xlock','xsnoop','mstream'],'R2L')      
  df['label'] = df['label'].replace(['ipsweep','mscan','nmap','portsweep','saint','satan'],'Probe')
  df['label'] = df['label'].replace(['buffer_overflow','loadmodule','perl','ps','rootkit','sqlattack','xterm'],'U2R')


# In[ ]:


change_label(train_data)


# In[ ]:


change_label(test_data)


# In[ ]:


test_data['label'].value_counts()


# In[ ]:


train_data['label'].value_counts()


# In[ ]:


def pie_plot(df, cols_list, rows, cols):
    fig, axes = plt.subplots(rows, cols)
    for ax, col in zip(axes.ravel(), cols_list):
        df[col].value_counts().plot(ax=ax, kind='pie', figsize=(15, 15), fontsize=10, autopct='%1.0f%%')
        ax.set_title(str(col), fontsize = 12)
    plt.show()


# In[ ]:


pie_plot(train_data, ['protocol_type', 'label'], 1, 2)


# In[ ]:


multi_data = train_data.copy()
multi_label = pd.DataFrame(multi_data.label)


# In[ ]:


multi_data_test = test_data.copy()
multi_label_test = pd.DataFrame(multi_data_test.label)


# In[ ]:


multi_label


# In[ ]:


std_scaler = StandardScaler()
def standardization(df,col):
  for i in col:
    arr = df[i]
    arr = np.array(arr)
    df[i] = std_scaler.fit_transform(arr.reshape(len(arr),1))
  return df

numeric_col = multi_data.select_dtypes(include='number').columns
data = standardization(multi_data,numeric_col)


# In[ ]:


numeric_col_test = multi_data_test.select_dtypes(include='number').columns
data_test = standardization(multi_data_test,numeric_col_test)


# In[ ]:


data_test


# In[ ]:


# Create a mapping for the 5 attack classes
# Define the classes and their numeric values
class_mapping = {'Dos': 0, 'normal': 1, 'Probe': 2, 'R2L': 3, 'U2R': 4}

# Map the labels to integers
multi_data['intrusion'] = multi_data['label'].map(class_mapping)

print(f"Unique intrusion values: {multi_data['intrusion'].unique()}")
multi_data


# In[ ]:


# Use the same class mapping for test data
# Define the classes and their numeric values
class_mapping = {'Dos': 0, 'normal': 1, 'Probe': 2, 'R2L': 3, 'U2R': 4}

# Map the labels to integers
multi_data_test['intrusion'] = multi_data_test['label'].map(class_mapping)

print(f"Unique intrusion values in test: {multi_data_test['intrusion'].unique()}")
multi_data_test


# In[ ]:


multi_data.drop(labels= [ 'label'], axis=1, inplace=True)
multi_data


# In[ ]:


multi_data_test.drop(labels= [ 'label'], axis=1, inplace=True)


# In[ ]:


np.array(test_data["label"])


# In[ ]:


test_data["label"].unique


# In[ ]:


# one-hot-encoding attack label
multi_data = pd.get_dummies(multi_data,columns=['protocol_type','service','flag'],prefix="",prefix_sep="")  
multi_data


# In[ ]:


# one-hot-encoding attack label
multi_data_test = pd.get_dummies(multi_data_test,columns=['protocol_type','service','flag'],prefix="",prefix_sep="")  
multi_data_test


# In[ ]:


unique_columns_multi_data = set(multi_data.columns) - set(multi_data_test.columns)
unique_columns_multi_data_test = set(multi_data_test.columns) - set(multi_data.columns)


print("Columns in multi_data but not in multi_data_test:", unique_columns_multi_data)
print("Columns in multi_data_test but not in multi_data:", unique_columns_multi_data_test)


multi_data = multi_data.drop(columns=unique_columns_multi_data)
multi_data


# In[ ]:


y_train_multi= multi_data[['intrusion']]
X_train_multi= multi_data.drop(labels=['intrusion'], axis=1)

print('X_train has shape:',X_train_multi.shape,'\ny_train has shape:',y_train_multi.shape)


# In[ ]:


y_test_multi= multi_data_test[['intrusion']]
X_test_multi= multi_data_test.drop(labels=['intrusion'], axis=1)

print('X_train has shape:',X_test_multi.shape,'\ny_train has shape:',y_test_multi.shape)


# In[ ]:


# Extract intrusion labels and create proper one-hot encoding
# Get the intrusion column values (should be 0-4 for 5 classes: Dos, normal, Probe, R2L, U2R)
y_train_labels = multi_data['intrusion'].values.astype('int')
print(f"Unique labels in y_train: {np.unique(y_train_labels)}")
print(f"Label count: {len(np.unique(y_train_labels))}")

# Use to_categorical for proper one-hot encoding (5 classes)
y_train_multi = to_categorical(y_train_labels, num_classes=5)
print(f"y_train_multi shape: {y_train_multi.shape}")
print(y_train_multi[:5])


# In[ ]:


# Extract intrusion labels and create proper one-hot encoding
# Get the intrusion column values (should be 0-4 for 5 classes: Dos, normal, Probe, R2L, U2R)
y_test_labels = multi_data_test['intrusion'].values.astype('int')
print(f"Unique labels in y_test: {np.unique(y_test_labels)}")
print(f"Label count: {len(np.unique(y_test_labels))}")

# Use to_categorical for proper one-hot encoding (5 classes)
y_test_multi = to_categorical(y_test_labels, num_classes=5)
print(f"y_test_multi shape: {y_test_multi.shape}")
print(y_test_multi[:5])


# In[ ]:





# In[ ]:


X_train = np.array(X_train_multi)
y_train = np.array(y_train_multi)


# In[ ]:


X_test=np.array(X_test_multi)
y_test=np.array(y_test_multi)


# In[ ]:


X_train = np.reshape(X_train, (X_train.shape[0], X_train.shape[1], 1))
X_train.shape


# In[ ]:


X_test = np.reshape(X_test, (X_test.shape[0], X_test.shape[1], 1))
X_test.shape


# In[ ]:


model = Sequential() # initializing model
# input layer and first layer with 50 neurons
model.add(Conv1D(32, 3, padding="same",input_shape = (X_train.shape[1], 1), activation='relu'))
model.add(MaxPool1D(pool_size=(4)))  
model.add(Dropout(0.2))
model.add(Conv1D(32, 3, padding="same", activation='relu'))
model.add(MaxPool1D(pool_size=(4)))  
model.add(Dropout(0.2))
model.add(Flatten())
model.add(Dense(units=50))
# output layer with softmax activation
model.add(Dense(units=5,activation='softmax'))


# In[ ]:


model.compile(loss='categorical_crossentropy', optimizer='adam', metrics=['accuracy'])


# In[ ]:


model.summary()


# In[ ]:


# Convert all arrays to float32 for TensorFlow compatibility
X_train = X_train.astype('float32')
X_test = X_test.astype('float32')
y_train = y_train.astype('float32')
y_test = y_test.astype('float32')

print("Data types before training:")
print(f"X_train: {X_train.dtype}, y_train: {y_train.dtype}")

# Train model
with tf.device('/GPU:0'):
    # Your Keras code here

    # test with GPU
    history = model.fit(X_train, y_train, epochs=100, batch_size=5000, validation_split=0.2)


# In[ ]:


print(X_train.dtype)
print(X_test.dtype)


# In[ ]:


# Convert all arrays to float32 for TensorFlow compatibility
X_train = X_train.astype('float32')
X_test = X_test.astype('float32')
y_train = y_train.astype('float32')
y_test = y_test.astype('float32')

print("Data types after conversion:")
print(f"X_train: {X_train.dtype}, y_train: {y_train.dtype}")
print(f"X_test: {X_test.dtype}, y_test: {y_test.dtype}")



# In[ ]:


X_train.shape


# In[ ]:


import tensorflow as tf

print("Num GPUs Available: ", len(tf.config.experimental.list_physical_devices('GPU')))
if tf.test.is_gpu_available():
    print("TensorFlow is using the GPU")
else:
    print("TensorFlow is not using the GPU")


# In[ ]:


tf.config.list_physical_devices('GPU')


# In[ ]:


# predicting target attribute on testing dataset
test_results = model.evaluate(X_test, y_test, verbose=1)
print(f'Test results - Loss: {test_results[0]} - Accuracy: {test_results[1]*100}%')


# In[ ]:


# Plot of accuracy vs epoch for train and test dataset
plt.plot(history.history['accuracy'])
plt.plot(history.history['val_accuracy'])
plt.title("Plot of accuracy vs epoch for train and test dataset")
plt.ylabel('accuracy')
plt.xlabel('epoch')
plt.show()


# In[ ]:


y_pred_test = model.predict(X_test, batch_size=500)

# For Plot curve
y_pred_evaluation_test = to_categorical(np.argmax(y_pred_test, axis=1), 5)

# For evaluation
y_pred_argmax_test=(np.argmax(y_pred_test, axis=1))

y_test_argmax=(np.argmax(y_test, axis=1))


# In[ ]:


# Calculating Area under the curve
def AUC(actual_class, pred_class, average = "micro"):

    #Making a set of all the unique classes 
    unique_class = set(actual_class)
    roc_auc_dict = {}
    for per_class in unique_class:

        #Making a list of all the classes except the current class 
        other_class = [x for x in unique_class if x != per_class]

        #Making the current class with label 1 and all other classes as a label 0
        new_actual_class = [0 if x in other_class else 1 for x in actual_class]
        new_pred_class = [0 if x in other_class else 1 for x in pred_class]

        # Calculating the roc_auc_score
        roc_auc = roc_auc_score(new_actual_class, new_pred_class, average = average)
        roc_auc_dict[per_class] = roc_auc

    return roc_auc_dict


# In[ ]:


def plot_roc_curve(y_test,y_pred, classes):
    n_classes=len(classes)
    fpr = dict()
    tpr = dict()
    roc_auc = dict()
    for i in range(n_classes):
        fpr[i], tpr[i], _ = roc_curve(y_test[:, i], y_pred[:, i])
        roc_auc[i] = auc(fpr[i], tpr[i])
    fpr["micro"], tpr["micro"], _ = roc_curve(y_test.ravel(), y_pred.ravel())
    roc_auc["micro"] = auc(fpr["micro"], tpr["micro"])
    lw=2
    all_fpr = np.unique(np.concatenate([fpr[i] for i in range(n_classes)]))

    mean_tpr = np.zeros_like(all_fpr)
    for i in range(n_classes):
        mean_tpr += np.interp(all_fpr, fpr[i], tpr[i])

    mean_tpr /= n_classes

    fpr["macro"] = all_fpr
    tpr["macro"] = mean_tpr
    roc_auc["macro"] = auc(fpr["macro"], tpr["macro"])

# Plot all ROC curves
    plt.figure(figsize=(10, 10))
    plt.plot(fpr["micro"],
    tpr["micro"],
    label="micro-average ROC curve (area = {0:0.2f})".format(roc_auc["micro"]),
    color="deeppink",
    linestyle=":",
    linewidth=4,)

    plt.plot(fpr["macro"],
    tpr["macro"],
    label="macro-average ROC curve (area = {0:0.2f})".format(roc_auc["macro"]),
    color="navy",
    linestyle=":",
    linewidth=4,
)

    colors = cycle(["aqua", "darkorange", "cornflowerblue"])
    for i, color in zip(range(n_classes), colors):
        plt.plot(
           fpr[i],
           tpr[i],
           color=color,
           lw=lw,
        label="ROC curve of {0} (area = {1:0.2f})".format(classes[i], roc_auc[i]),
    )

    plt.plot([0, 1], [0, 1], "k--", lw=lw)
    plt.xlim([0.0, 1.0])
    plt.ylim([0.0, 1.05])
    plt.xlabel("False Positive Rate")
    plt.ylabel("True Positive Rate")
    plt.title("AUC")
    plt.legend(loc="lower right")
    plt.show()


# In[ ]:


import itertools
from itertools import cycle


# In[ ]:


def plot_confusion_matrix(cm, classes,
                          normalize=False,
                          title='Confusion matrix',
                          cmap=plt.cm.Blues):
    """
    Prints and plots the confusion matrix.
    """
    if normalize:
        cm = cm.astype('float') / cm.sum(axis=1)[:, np.newaxis]
        print("Normalized confusion matrix")
    else:
        print('Confusion matrix, without normalization')

    plt.imshow(cm, interpolation='nearest', cmap=cmap)
    plt.title(title)
    plt.colorbar()
    tick_marks = np.arange(len(classes))
    plt.xticks(tick_marks, classes, rotation=45)
    plt.yticks(tick_marks, classes)

    fmt = '.2f' if normalize else 'd'
    thresh = cm.max() / 2.
    for i, j in itertools.product(range(cm.shape[0]), range(cm.shape[1])):
        plt.text(j, i, format(cm[i, j], fmt),
                 horizontalalignment="center",
                 color="white" if cm[i, j] > thresh else "black")

    plt.tight_layout()
    plt.ylabel('True label')
    plt.xlabel('Predicted label')


# In[ ]:


# predicting target attribute on testing dataset
test_results = model.evaluate(X_test, y_test, verbose=1)
print(f'Test results - Loss: {test_results[0]} - Accuracy: {test_results[1]*100}%')


# In[ ]:


print('AUC Score is on Test : ' , AUC(y_test_argmax, y_pred_argmax_test))


# In[ ]:


from sklearn.metrics import classification_report
classes=['normal', 'Dos','Probe', 'R2L','U2R']

print("Classification Report on Data Test \n" , classification_report(y_test_argmax, y_pred_argmax_test, target_names=classes))


# In[ ]:


# Compute confusion matrix
from sklearn.metrics import confusion_matrix

cnf_matrix = confusion_matrix(y_test_argmax, y_pred_argmax_test)

#DL confusion matrix

# Plot non-normalized confusion matri
# 
# x
plt.figure(figsize=(7, 7))
plot_confusion_matrix(cnf_matrix, classes=classes,
                      title='Test Confusion matrix')
plt.savefig('dl_confusion_matrix.png')


# In[ ]:


from sklearn.ensemble import RandomForestClassifier, RandomForestRegressor

rf = RandomForestClassifier().fit(X_train_multi, y_train_labels)


# In[ ]:


y_pred_test = rf.predict(X_test_multi)

y_pred_test


# In[ ]:


# Instead of inverse loading le2, we can just use y_pred_test directly against our mapping
# Create confusion matrix with the predicted indices (0-4) against actual indices
cm = confusion_matrix(multi_data_test["intrusion"].values.astype('int'), y_pred_test)


# In[ ]:


# List of classes
classes = ["Dos", "normal", "Probe", "R2L", "U2R"]

# Plot non-normalized confusion matrix
plt.figure()
plot_confusion_matrix(cm, classes=classes, title='Confusion matrix, without normalization')
plt.savefig('rf_confusion_matrix_non_normalized.png')

# Plot normalized confusion matrix
plt.figure()
plot_confusion_matrix(cm, classes=classes, normalize=True, title='Normalized confusion matrix')
plt.savefig('rf_confusion_matrix_normalized.png')


# In[ ]:




